import { createElement, Fragment, type ReactNode } from 'react'

/** Insert values into a translated sentence while keeping interactive elements. */
export function fillMessage(message: string, values: Record<string, ReactNode>): ReactNode[] {
  return message.split(/(\{[A-Za-z][A-Za-z0-9_]*\})/g).filter((part) => part !== '').map((part, i) => {
    const match = /^\{([A-Za-z][A-Za-z0-9_]*)\}$/.exec(part)
    const key = match?.[1]
    if (key !== undefined && Object.prototype.hasOwnProperty.call(values, key)) {
      return createElement(Fragment, { key: i }, values[key])
    }
    return part
  })
}

/** Fill a complete translated sentence in one pass, so inserted values stay literal. */
export function fillText(message: string, values: Record<string, string | number>): string {
  return message.replace(/\{([A-Za-z][A-Za-z0-9_]*)\}/g, (whole, key: string) =>
    Object.prototype.hasOwnProperty.call(values, key) ? String(values[key]) : whole)
}
