import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from './lib/router'
import './index.css'
import App from './App'
import Login from './components/Login'
import Toasts from './components/Toasts'
import FeatureTour from './components/FeatureTour'
import { initTheme } from './lib/theme'
import { connectGateway, disconnectGateway } from './lib/ws'
import { probeSession, session } from './lib/session'
import RecoveryBanner from './components/RecoveryBanner'
import LockScreen from './components/LockScreen'
import { clearLocked, isLocked, onLocked } from './lib/idleLock'
import { useStore } from './store'
import FirstRunFinish, { firstRunPending } from './components/FirstRunFinish'
import SupportHost from './components/SupportHost'
import { installAppLogCapture } from './lib/support'

initTheme()
installAppLogCapture()
const root = createRoot(document.getElementById('root')!)
const start = () => {
  connectGateway((ev) => useStore.getState().applyEvent(ev))
  root.render(
    <StrictMode>
      <BrowserRouter>
        {session.probe.recovery?.pending ? (
          <div className="h-full flex flex-col">
            <RecoveryBanner recovery={session.probe.recovery} />
            <div className="flex-1 min-h-0"><App /></div>
          </div>
        ) : <App />}
        <SupportHost><FeatureTour /></SupportHost>
        <Toasts />
      </BrowserRouter>
    </StrictMode>,
  )
}

// Idle lock (G2-50): a locked window drops the app and everything it held; the session and other windows stay.
const lock = () => {
  disconnectGateway()
  useStore.setState(useStore.getInitialState(), true)
  root.render(<StrictMode><LockScreen onUnlocked={() => { clearLocked(); start() }} /></StrictMode>)
}
onLocked(lock)

// A passkey sign-in keeps the in-memory session key. A full reload would drop a shared-device key,
// and the reload report would then end that new session.
window.addEventListener('handyswarm-signed-in', () => {
  probeSession().then((ok) => {
    if (isLocked()) return
    if (ok && firstRunPending()) {
      root.render(<StrictMode><FirstRunFinish onDone={() => start()} /></StrictMode>)
      return
    }
    if (ok) start()
    else root.render(<StrictMode><Login /></StrictMode>)
  }).catch(() => { if (!isLocked()) root.render(<StrictMode><Login /></StrictMode>) })
})

if (import.meta.env.VITE_SKEIN_BACKEND !== 'go') {
  // Mock mode: no sign-in; the in-page mock session is already "Owner".
  start()
} else {
  // Go mode: the HttpOnly session cookie decides. No cookie → sign-in screen; the gateway only opens once signed in.
  probeSession().then((ok) => {
    if (isLocked()) return
    if (ok && firstRunPending()) {
      root.render(<StrictMode><FirstRunFinish onDone={() => start()} /></StrictMode>)
      return
    }
    if (ok) start()
    else root.render(<StrictMode><Login /></StrictMode>)
  })
    .catch(() => { if (!isLocked()) root.render(<StrictMode><Login /></StrictMode>) })
}
