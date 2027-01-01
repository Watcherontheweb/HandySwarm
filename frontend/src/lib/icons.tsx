import type { SVGProps } from 'react'

type IconProps = SVGProps<SVGSVGElement> & { size?: number | string }

function Icon({ size = 24, children, ...rest }: IconProps) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" {...rest}>
      {children}
    </svg>
  )
}

export function Activity(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function AlertTriangle(props: IconProps) {
  return <Icon {...props}><path d="M12 4l9 16H3z"/><path d="M12 10v4M12 17h.01"/></Icon>
}

export function Archive(props: IconProps) {
  return <Icon {...props}><rect x="3" y="4" width="18" height="4"/><path d="M5 8v12h14V8M10 12h4"/></Icon>
}

export function ArchiveRestore(props: IconProps) {
  return <Icon {...props}><rect x="3" y="4" width="18" height="4"/><path d="M5 8v12h14V8M10 12h4"/></Icon>
}

export function ArrowDown(props: IconProps) {
  return <Icon {...props}><path d="M6 9l6 6 6-6"/></Icon>
}

export function ArrowLeftRight(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function ArrowRight(props: IconProps) {
  return <Icon {...props}><path d="M9 6l6 6-6 6"/></Icon>
}

export function ArrowUp(props: IconProps) {
  return <Icon {...props}><path d="M6 15l6-6 6 6"/></Icon>
}

export function BarChart3(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function BellRing(props: IconProps) {
  return <Icon {...props}><path d="M6 16h12l-1.5-2V10a4.5 4.5 0 0 0-9 0v4z"/><path d="M10 18a2 2 0 0 0 4 0"/></Icon>
}

export function BookOpen(props: IconProps) {
  return <Icon {...props}><path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5"/></Icon>
}

export function Bot(props: IconProps) {
  return <Icon {...props}><rect x="5" y="8" width="14" height="10" rx="2"/><path d="M12 4v4M9 13h.01M15 13h.01"/></Icon>
}

export function Boxes(props: IconProps) {
  return <Icon {...props}><rect x="4" y="4" width="7" height="7"/><rect x="13" y="4" width="7" height="7"/><rect x="4" y="13" width="7" height="7"/><rect x="13" y="13" width="7" height="7"/></Icon>
}

export function Brain(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function Check(props: IconProps) {
  return <Icon {...props}><path d="M5 12l5 5 9-10"/></Icon>
}

export function CheckCircle2(props: IconProps) {
  return <Icon {...props}><path d="M5 12l5 5 9-10"/></Icon>
}

export function ChevronDown(props: IconProps) {
  return <Icon {...props}><path d="M6 9l6 6 6-6"/></Icon>
}

export function ChevronLeft(props: IconProps) {
  return <Icon {...props}><path d="M15 6l-6 6 6 6"/></Icon>
}

export function ChevronRight(props: IconProps) {
  return <Icon {...props}><path d="M9 6l6 6-6 6"/></Icon>
}

export function CircleDashed(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function CircleSlash(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function Clock(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></Icon>
}

export function Cloud(props: IconProps) {
  return <Icon {...props}><path d="M7 18h10a4 4 0 0 0 0-8 6 6 0 0 0-11-1A4 4 0 0 0 7 18z"/></Icon>
}

export function Code2(props: IconProps) {
  return <Icon {...props}><path d="M8 8l-4 4 4 4M16 8l4 4-4 4"/></Icon>
}

export function Coffee(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function Compass(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/></Icon>
}

export function Copy(props: IconProps) {
  return <Icon {...props}><rect x="8" y="8" width="11" height="11" rx="1"/><path d="M5 15V5h10"/></Icon>
}

export function Cpu(props: IconProps) {
  return <Icon {...props}><rect x="4" y="5" width="16" height="6" rx="1"/><rect x="4" y="13" width="16" height="6" rx="1"/></Icon>
}

export function Crown(props: IconProps) {
  return <Icon {...props}><path d="M4 17h16l-1-9-4 4-3-6-3 6-4-4z"/></Icon>
}

export function Database(props: IconProps) {
  return <Icon {...props}><rect x="4" y="5" width="16" height="6" rx="1"/><rect x="4" y="13" width="16" height="6" rx="1"/></Icon>
}

export function Eye(props: IconProps) {
  return <Icon {...props}><path d="M2 12s4-6 10-6 10 6 10 6-4 6-10 6S2 12 2 12z"/><circle cx="12" cy="12" r="2.5"/></Icon>
}

export function EyeOff(props: IconProps) {
  return <Icon {...props}><path d="M3 3l18 18M10 10a3 3 0 0 0 4 4"/><path d="M2 12s4-6 10-6c2 0 3.7.6 5.2 1.5M22 12s-4 6-10 6c-1.5 0-2.9-.3-4.1-.9"/></Icon>
}

export function FileCheck2(props: IconProps) {
  return <Icon {...props}><path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5"/></Icon>
}

export function FileText(props: IconProps) {
  return <Icon {...props}><path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5"/></Icon>
}

export function Fingerprint(props: IconProps) {
  return <Icon {...props}><circle cx="8" cy="12" r="3"/><path d="M11 12h9v3M17 12v3"/></Icon>
}

export function FlaskConical(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function Folder(props: IconProps) {
  return <Icon {...props}><path d="M3 7h6l2 2h10v10H3z"/></Icon>
}

export function FolderKanban(props: IconProps) {
  return <Icon {...props}><path d="M3 7h6l2 2h10v10H3z"/></Icon>
}

export function FolderLock(props: IconProps) {
  return <Icon {...props}><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></Icon>
}

export function Gauge(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function GitBranch(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function Globe(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/></Icon>
}

export function GraduationCap(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function HardDrive(props: IconProps) {
  return <Icon {...props}><rect x="4" y="5" width="16" height="6" rx="1"/><rect x="4" y="13" width="16" height="6" rx="1"/></Icon>
}

export function Hash(props: IconProps) {
  return <Icon {...props}><path d="M9 4L7 20M17 4l-2 16M4 9h16M3 15h16"/></Icon>
}

export function HeartPulse(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function HelpCircle(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 0 1 4.8.8c0 1.7-2.3 2.2-2.3 3.4"/><path d="M12 17h.01"/></Icon>
}

export function History(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M12 8v5l3 2"/></Icon>
}

export function KeyRound(props: IconProps) {
  return <Icon {...props}><circle cx="8" cy="12" r="3"/><path d="M11 12h9v3M17 12v3"/></Icon>
}

export function Laptop(props: IconProps) {
  return <Icon {...props}><rect x="4" y="5" width="16" height="6" rx="1"/><rect x="4" y="13" width="16" height="6" rx="1"/></Icon>
}

export function Layers(props: IconProps) {
  return <Icon {...props}><rect x="4" y="4" width="7" height="7"/><rect x="13" y="4" width="7" height="7"/><rect x="4" y="13" width="7" height="7"/><rect x="13" y="13" width="7" height="7"/></Icon>
}

export function LayoutGrid(props: IconProps) {
  return <Icon {...props}><rect x="4" y="4" width="7" height="7"/><rect x="13" y="4" width="7" height="7"/><rect x="4" y="13" width="7" height="7"/><rect x="13" y="13" width="7" height="7"/></Icon>
}

export function LifeBuoy(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function Link2(props: IconProps) {
  return <Icon {...props}><path d="M8 12l6-6a3 3 0 0 1 4 4l-8 8a4 4 0 0 1-6-6l8-8"/></Icon>
}

export function ListChecks(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function ListOrdered(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function Loader2(props: IconProps) {
  return <Icon {...props}><path d="M20 12a8 8 0 1 1-2.3-5.6"/><path d="M20 4v5h-5"/></Icon>
}

export function Lock(props: IconProps) {
  return <Icon {...props}><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></Icon>
}

export function LockOpen(props: IconProps) {
  return <Icon {...props}><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 7-2"/></Icon>
}

export function LogOut(props: IconProps) {
  return <Icon {...props}><path d="M10 5H5v14h5M14 8l4 4-4 4M9 12h9"/></Icon>
}

export function Mail(props: IconProps) {
  return <Icon {...props}><rect x="3" y="6" width="18" height="12" rx="2"/><path d="M3 8l9 6 9-6"/></Icon>
}

export function MessageSquare(props: IconProps) {
  return <Icon {...props}><rect x="6" y="6" width="12" height="12" rx="1"/></Icon>
}

export function MessageSquarePlus(props: IconProps) {
  return <Icon {...props}><path d="M12 5v14M5 12h14"/></Icon>
}

export function Mic(props: IconProps) {
  return <Icon {...props}><rect x="9" y="3" width="6" height="10" rx="3"/><path d="M6 11a6 6 0 0 0 12 0M12 17v4"/></Icon>
}

export function MicOff(props: IconProps) {
  return <Icon {...props}><rect x="9" y="3" width="6" height="10" rx="3"/><path d="M6 11a6 6 0 0 0 12 0M12 17v4"/></Icon>
}

export function Moon(props: IconProps) {
  return <Icon {...props}><path d="M16 3a8 8 0 1 0 5 13 7 7 0 0 1-5-13z"/></Icon>
}

export function Network(props: IconProps) {
  return <Icon {...props}><path d="M4 10a12 12 0 0 1 16 0M7 13a8 8 0 0 1 10 0M10 16a4 4 0 0 1 4 0"/><circle cx="12" cy="19" r="1"/></Icon>
}

export function PanelLeft(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function Paperclip(props: IconProps) {
  return <Icon {...props}><path d="M8 12l6-6a3 3 0 0 1 4 4l-8 8a4 4 0 0 1-6-6l8-8"/></Icon>
}

export function Pencil(props: IconProps) {
  return <Icon {...props}><path d="M4 20l4-1 10-10-3-3L5 16z"/></Icon>
}

export function Pin(props: IconProps) {
  return <Icon {...props}><path d="M9 3h6l-1 6 3 3H7l3-3z"/><path d="M12 12v9"/></Icon>
}

export function PinOff(props: IconProps) {
  return <Icon {...props}><path d="M9 3h6l-1 6 3 3H7l3-3z"/><path d="M12 12v9"/></Icon>
}

export function Play(props: IconProps) {
  return <Icon {...props}><path d="M8 5v14l11-7z"/></Icon>
}

export function Plus(props: IconProps) {
  return <Icon {...props}><path d="M12 5v14M5 12h14"/></Icon>
}

export function Radio(props: IconProps) {
  return <Icon {...props}><path d="M4 10a12 12 0 0 1 16 0M7 13a8 8 0 0 1 10 0M10 16a4 4 0 0 1 4 0"/><circle cx="12" cy="19" r="1"/></Icon>
}

export function RefreshCw(props: IconProps) {
  return <Icon {...props}><path d="M20 12a8 8 0 1 1-2.3-5.6"/><path d="M20 4v5h-5"/></Icon>
}

export function RotateCcw(props: IconProps) {
  return <Icon {...props}><path d="M20 12a8 8 0 1 1-2.3-5.6"/><path d="M20 4v5h-5"/></Icon>
}

export function ScrollText(props: IconProps) {
  return <Icon {...props}><path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5"/></Icon>
}

export function Search(props: IconProps) {
  return <Icon {...props}><circle cx="11" cy="11" r="6"/><path d="M20 20l-4-4"/></Icon>
}

export function SendHorizontal(props: IconProps) {
  return <Icon {...props}><path d="M4 12h14M13 6l6 6-6 6"/></Icon>
}

export function Server(props: IconProps) {
  return <Icon {...props}><rect x="4" y="5" width="16" height="6" rx="1"/><rect x="4" y="13" width="16" height="6" rx="1"/></Icon>
}

export function Settings(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></Icon>
}

export function Share2(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function Shield(props: IconProps) {
  return <Icon {...props}><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/></Icon>
}

export function ShieldAlert(props: IconProps) {
  return <Icon {...props}><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/></Icon>
}

export function ShieldCheck(props: IconProps) {
  return <Icon {...props}><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/></Icon>
}

export function ShieldQuestion(props: IconProps) {
  return <Icon {...props}><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/></Icon>
}

export function ShieldX(props: IconProps) {
  return <Icon {...props}><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/></Icon>
}

export function SkipForward(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function SlidersHorizontal(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="3"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2 2M16.4 16.4l2 2M18.4 5.6l-2 2M7.6 16.4l-2 2"/></Icon>
}

export function SmilePlus(props: IconProps) {
  return <Icon {...props}><path d="M12 5v14M5 12h14"/></Icon>
}

export function Sparkles(props: IconProps) {
  return <Icon {...props}><path d="M12 3l2.2 6.2H21l-5 3.8 1.9 6L12 15.8 6.1 19l1.9-6-5-3.8h6.8z"/></Icon>
}

export function Square(props: IconProps) {
  return <Icon {...props}><rect x="6" y="6" width="12" height="12" rx="1"/></Icon>
}

export function Store(props: IconProps) {
  return <Icon {...props}><rect x="4" y="4" width="7" height="7"/><rect x="13" y="4" width="7" height="7"/><rect x="4" y="13" width="7" height="7"/><rect x="13" y="13" width="7" height="7"/></Icon>
}

export function Sun(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5L19 19M19 5l-1.5 1.5M6.5 17.5L5 19"/></Icon>
}

export function Tag(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function Terminal(props: IconProps) {
  return <Icon {...props}><path d="M8 8l-4 4 4 4M16 8l4 4-4 4"/></Icon>
}

export function Ticket(props: IconProps) {
  return <Icon {...props}><circle cx="8" cy="12" r="3"/><path d="M11 12h9v3M17 12v3"/></Icon>
}

export function Trash2(props: IconProps) {
  return <Icon {...props}><path d="M4 7h16M9 7V5h6v2M7 7l1 13h8l1-13"/></Icon>
}

export function UserPlus(props: IconProps) {
  return <Icon {...props}><path d="M12 5v14M5 12h14"/></Icon>
}

export function UserRound(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="8" r="3"/><path d="M5 19c1.5-3 4-4.5 7-4.5S17.5 16 19 19"/></Icon>
}

export function UserRoundCog(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="8" r="3"/><path d="M5 19c1.5-3 4-4.5 7-4.5S17.5 16 19 19"/></Icon>
}

export function Users(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="8" r="3"/><path d="M5 19c1.5-3 4-4.5 7-4.5S17.5 16 19 19"/></Icon>
}

export function Volume2(props: IconProps) {
  return <Icon {...props}><path d="M4 10h4l5-4v12l-5-4H4z"/><path d="M16 9a4 4 0 0 1 0 6"/></Icon>
}

export function VolumeX(props: IconProps) {
  return <Icon {...props}><path d="M4 10h4l5-4v12l-5-4H4z"/><path d="M16 9a4 4 0 0 1 0 6"/></Icon>
}

export function Waves(props: IconProps) {
  return <Icon {...props}><circle cx="12" cy="12" r="8"/><path d="M8 12h8"/></Icon>
}

export function Wifi(props: IconProps) {
  return <Icon {...props}><path d="M4 10a12 12 0 0 1 16 0M7 13a8 8 0 0 1 10 0M10 16a4 4 0 0 1 4 0"/><circle cx="12" cy="19" r="1"/></Icon>
}

export function Wrench(props: IconProps) {
  return <Icon {...props}><path d="M14 7a4 4 0 0 0-5 5L4 17l3 3 5-5a4 4 0 0 0 5-5l-2 2-2-2z"/></Icon>
}

export function X(props: IconProps) {
  return <Icon {...props}><path d="M6 6l12 12M18 6L6 18"/></Icon>
}

export function XCircle(props: IconProps) {
  return <Icon {...props}><path d="M6 6l12 12M18 6L6 18"/><circle cx="12" cy="12" r="9"/></Icon>
}

export function Zap(props: IconProps) {
  return <Icon {...props}><path d="M12 3l2.2 6.2H21l-5 3.8 1.9 6L12 15.8 6.1 19l1.9-6-5-3.8h6.8z"/></Icon>
}
