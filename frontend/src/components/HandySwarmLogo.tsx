import { APP_NAME } from '../lib/brand'

/** Official HandySwarm monochrome mark, adapting cleanly to dark and light themes. */
export default function HandySwarmLogo({ size = 28, className = '' }: { size?: number; className?: string }) {
  return (
    <img
      src="/handyswarm-icon.svg"
      alt={APP_NAME}
      width={size}
      height={size}
      className={`select-none object-contain rounded-lg [html[data-theme="light"]_&]:invert ${className}`}
      data-brand-logo
    />
  )
}
