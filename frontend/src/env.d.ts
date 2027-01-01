// Ambient types for the build and test runners. Clean-room declarations.
interface ImportMetaEnv {
  readonly VITE_SKEIN_BACKEND?: string
  readonly VITE_SKEIN_DEVNODE?: string
  readonly VITE_HANDYSWARM_VERSION?: string
  readonly DEV?: boolean
  readonly PROD?: boolean
}
interface ImportMeta {
  readonly env: ImportMetaEnv
  readonly url: string
}
declare module '*.css'
declare module '*?raw' {
  const source: string
  export default source
}
