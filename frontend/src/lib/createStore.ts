import { useSyncExternalStore } from 'react'

type SetState<T> = {
  (partial: Partial<T> | ((state: T) => Partial<T>), replace?: boolean): void
}

type StoreApi<T> = {
  setState: SetState<T>
  getState: () => T
  getInitialState: () => T
  subscribe: (listener: () => void) => () => void
}

export type UseStore<T> = {
  (): T
  <U>(selector: (state: T) => U): U
} & StoreApi<T>

/** Small app store with the same selector and setState shape the UI already uses. */
export function createStore<T extends object>(initializer: (set: SetState<T>, get: () => T) => T): UseStore<T> {
  let state: T
  const listeners = new Set<() => void>()
  const get = () => state
  const set: SetState<T> = (partial, replace) => {
    const next = typeof partial === 'function' ? partial(state) : partial
    if (Object.is(next, state)) return
    state = replace ? (next as T) : Object.assign({}, state, next)
    listeners.forEach((l) => l())
  }
  state = initializer(set, get)
  const initial = state
  const subscribe = (listener: () => void) => {
    listeners.add(listener)
    return () => { listeners.delete(listener) }
  }
  const useStore = ((selector?: (state: T) => unknown) => {
    const snap = useSyncExternalStore(subscribe, get, get)
    return selector ? selector(snap) : snap
  }) as UseStore<T>
  useStore.setState = set
  useStore.getState = get
  useStore.getInitialState = () => initial
  useStore.subscribe = subscribe
  return useStore
}
