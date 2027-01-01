import { describe as nodeDescribe, it as nodeIt, beforeEach as nodeBefore, afterEach as nodeAfter } from 'node:test'
import assert from 'node:assert/strict'

export const describe = nodeDescribe
export const it = nodeIt
export const beforeEach = nodeBefore
export const afterEach = nodeAfter

function wrap(actual, negated = false) {
  const check = (cond, msg) => { if (negated ? cond : !cond) assert.fail(msg) }
  const api = {
    get not() { return wrap(actual, !negated) },
    toBe(expected) { check(Object.is(actual, expected), `expected ${actual} to be ${expected}`) },
    toEqual(expected) { check(partial(actual, expected), 'expected equal') },
    toContain(expected) {
      const ok = typeof actual === 'string' ? actual.includes(expected) : Array.from(actual ?? []).includes(expected)
      check(ok, `expected ${JSON.stringify(actual)} to contain ${JSON.stringify(expected)}`)
    },
    toMatch(expected) {
      const ok = expected instanceof RegExp ? expected.test(String(actual)) : String(actual).includes(String(expected))
      check(ok, `expected ${actual} to match ${expected}`)
    },
    toBeNull() { check(actual === null, `expected null, got ${actual}`) },
    toBeUndefined() { check(actual === undefined, `expected undefined`) },
    toBeDefined() { check(actual !== undefined, 'expected defined') },
    toBeTruthy() { check(!!actual, 'expected truthy') },
    toHaveLength(n) { check(actual?.length === n, `expected length ${n}, got ${actual?.length}`) },
    toBeGreaterThan(n) { check(actual > n, `expected ${actual} > ${n}`) },
    toBeGreaterThanOrEqual(n) { check(actual >= n, `expected ${actual} >= ${n}`) },
    toBeLessThan(n) { check(actual < n, `expected ${actual} < ${n}`) },
    toBeInstanceOf(cls) { check(actual instanceof cls, 'expected instance') },
    toBeCloseTo(n, p = 2) { check(Math.abs(actual - n) < 10 ** -p / 2, 'expected close') },
    toMatchObject(expected) { const ok = partial(actual, expected); check(ok, 'expected object to match') },
    toThrow(expected) {
      let threw = false, err
      try { actual() } catch (e) { threw = true; err = e }
      check(threw, 'expected throw')
      if (expected && threw) {
        const msg = String(err?.message ?? err)
        const ok = expected instanceof RegExp ? expected.test(msg) : msg.includes(String(expected))
        check(ok, `throw mismatch ${msg}`)
      }
    },
    toHaveBeenCalled() { check((actual?.mock?.calls?.length ?? 0) > 0, 'expected called') },
    toHaveBeenCalledTimes(n) { check((actual?.mock?.calls?.length ?? 0) === n, `expected ${n} calls, got ${actual?.mock?.calls?.length}`) },
    toHaveBeenCalledWith(...args) {
      const calls = actual?.mock?.calls ?? []
      const ok = calls.some((c) => { try { assert.deepEqual(c, args); return true } catch { return false } })
      check(ok, 'expected call with args')
    },
    toHaveBeenLastCalledWith(...args) {
      const calls = actual?.mock?.calls ?? []
      const last = calls[calls.length - 1]
      let ok = false
      try { assert.deepEqual(last, args); ok = true } catch {}
      check(ok, 'expected last call')
    },
  }
  return api
}

function partial(actual, expected) {
  if (expected && expected.__any) return expected.__any(actual)
  if (expected && typeof expected === 'object') {
    if (!actual || typeof actual !== 'object') return false
    if (Array.isArray(expected)) {
      if (!Array.isArray(actual) || actual.length !== expected.length) return false
      return expected.every((v, i) => partial(actual[i], v))
    }
    return Object.keys(expected).every((k) => partial(actual[k], expected[k]))
  }
  return Object.is(actual, expected)
}

expect.any = (cls) => ({ __any: (v) => cls === String ? typeof v === 'string' : v instanceof cls })
expect.arrayContaining = (items) => ({ __any: (v) => Array.isArray(v) && items.every((item) => v.some((x) => partial(x, item))) })

export function expect(actual) {
  const api = wrap(actual)
  api.rejects = {
    async toBeInstanceOf(cls) { const v = await actual.then(() => null, (e) => e); if (!(v instanceof cls)) assert.fail('expected rejection instance') },
    async toBeTruthy() { const v = await actual.then(() => null, (e) => e); if (!v) assert.fail('expected rejection') },
    async toThrow(expected) {
      let threw = false, err
      try { await actual } catch (e) { threw = true; err = e }
      if (!threw) assert.fail('expected rejection')
      if (expected) {
        const msg = String(err?.message ?? err)
        const ok = expected instanceof RegExp ? expected.test(msg) : msg.includes(String(expected))
        if (!ok) assert.fail(`rejection mismatch ${msg}`)
      }
    },
  }
  api.resolves = {
    async toBe(expected) { assert.equal(await actual, expected) },
    async toEqual(expected) { assert.deepEqual(await actual, expected) },
    async toBeTruthy() { if (!(await actual)) assert.fail('expected truthy') },
  }
  return api
}

function fn(impl) {
  const mock = function (...args) {
    mock.mock.calls.push(args)
    if (mock._impl) return mock._impl.apply(this, args)
  }
  mock.mock = { calls: [] }
  mock._impl = impl
  mock.mockImplementation = (f) => { mock._impl = f; return mock }
  mock.mockResolvedValue = (v) => { mock._impl = async () => v; return mock }
  mock.mockReturnValue = (v) => { mock._impl = () => v; return mock }
  mock.mockClear = () => { mock.mock.calls = []; return mock }
  return mock
}

const stubs = []
export const vi = {
  fn,
  mocked(x) { return x },
  mock() {},
  stubGlobal(name, value) {
    stubs.push([name, Object.getOwnPropertyDescriptor(globalThis, name)])
    Object.defineProperty(globalThis, name, { configurable: true, writable: true, value })
  },
  unstubAllGlobals() {
    while (stubs.length) {
      const [name, desc] = stubs.pop()
      if (desc) Object.defineProperty(globalThis, name, desc)
      else delete globalThis[name]
    }
  },
  stubEnv(name, value) { globalThis.__viteEnv = globalThis.__viteEnv ?? {}; globalThis.__viteEnv[name] = value },
  unstubAllEnvs() { globalThis.__viteEnv = {} },
  useFakeTimers() {},
  useRealTimers() {},
  advanceTimersByTime() {},
}
