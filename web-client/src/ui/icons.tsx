import type { ComponentType, ReactNode } from 'react';

export interface IconProps {
  className?: string;
  'aria-hidden'?: boolean | 'true' | 'false';
  'aria-label'?: string;
}

/** One of ours or one of lucide's. */
export type Icon = ComponentType<IconProps>;

const LINE = { fill: 'none', stroke: 'currentColor', strokeWidth: 2.2, strokeLinecap: 'round', strokeLinejoin: 'round' } as const;

/**
 * The app draws its symbols in two tones: the shape at 42 %, what matters about it on top at full
 * strength. The app's own set can't be published, so these are drawn for this page.
 */
function twoTone(soft: ReactNode, full: ReactNode): Icon {
  return function TwoToneIcon(props) {
    return (
      <svg viewBox="0 0 24 24" fill="currentColor" xmlns="http://www.w3.org/2000/svg" {...props}>
        <g opacity="0.42">{soft}</g>
        {full}
      </svg>
    );
  };
}

const COG = 'M9.8 5 10.4 2.5H13.6L14.2 5 15.4 5.5 17.5 4.2 19.8 6.5 18.5 8.6 19 9.8 21.5 10.4V13.6L19 14.2 18.5 15.4 19.8 17.5 17.5 19.8 15.4 18.5 14.2 19 13.6 21.5H10.4L9.8 19 8.6 18.5 6.5 19.8 4.2 17.5 5.5 15.4 5 14.2 2.5 13.6V10.4L5 9.8 5.5 8.6 4.2 6.5 6.5 4.2 8.6 5.5Z';
const SHIELD = 'M12 2 20.5 5V11.2C20.5 16.4 17.1 20.4 12 22.2 6.9 20.4 3.5 16.4 3.5 11.2V5Z';

export const PoolIcon = twoTone(
  <g {...LINE}><path d="M5 3.8a9 9 0 0 0 0 10.4M19 3.8a9 9 0 0 1 0 10.4" /><path d="M8 6.2a4.8 4.8 0 0 0 0 5.6M16 6.2a4.8 4.8 0 0 1 0 5.6" /></g>,
  <path d="M12 6.4a2.6 2.6 0 0 1 1.3 4.85V21a1.3 1.3 0 0 1-2.6 0v-9.75A2.6 2.6 0 0 1 12 6.4Z" />,
);
export const ChatsIcon = twoTone(
  <path d="M9 2.5c-4.2 0-7.5 2.8-7.5 6.3 0 1.6.7 3 1.8 4.1-.1 1-.6 2-1.4 2.7-.3.3-.1.8.3.8 1.6 0 3-.5 4.1-1.3.8.2 1.7.3 2.7.3 4.2 0 7.5-2.9 7.5-6.5S13.2 2.5 9 2.5Z" />,
  <path d="M18.2 9.6c-.5 4-4 6.9-8.3 7.2 1.3 1.9 3.7 3.1 6.4 3.1.8 0 1.6-.1 2.3-.3 1 .8 2.4 1.3 3.9 1.3.4 0 .6-.5.3-.8-.7-.6-1.2-1.5-1.3-2.5.9-1 1.5-2.2 1.5-3.6 0-2-1.9-3.7-4.8-4.4Z" />,
);
export const CogIcon = twoTone(<circle cx="12" cy="12" r="3.4" />, <path fillRule="evenodd" strokeLinejoin="round" stroke="currentColor" strokeWidth="1" d={`${COG}M12 8.2A3.8 3.8 0 1 0 12 15.8 3.8 3.8 0 0 0 12 8.2Z`} />);
export const MoonIcon = twoTone(<circle cx="17.6" cy="6" r="1.5" />, <path d="M13.2 2.6a.8.8 0 0 1 .3 1.4 7.6 7.6 0 0 0 5.6 13.4.8.8 0 0 1 .7 1.3A10 10 0 1 1 13.2 2.6Z" />);
export const SunIcon = twoTone(
  <g {...LINE}><path d="M12 1.8v2.4M12 19.8v2.4M1.8 12h2.4M19.8 12h2.4M4.8 4.8l1.7 1.7M17.5 17.5l1.7 1.7M4.8 19.2l1.7-1.7M17.5 6.5l1.7-1.7" /></g>,
  <circle cx="12" cy="12" r="5" />,
);
export const AutoIcon = twoTone(<path d="M12 2a10 10 0 0 1 0 20Z" />, <path d="M12 2a10 10 0 0 0 0 20Z" />);
export const ShieldIcon = twoTone(<path d="M12 2 20.5 5V11.2C20.5 16.4 17.1 20.4 12 22.2Z" />, <path d="M12 2 3.5 5V11.2C3.5 16.4 6.9 20.4 12 22.2Z" />);
export const ShieldAlertIcon = twoTone(<path d={SHIELD} />, <g><path d="M10.7 7h2.6l-.4 6.2h-1.8Z" /><circle cx="12" cy="16" r="1.4" /></g>);
export const ProfileIcon = twoTone(<circle cx="12" cy="12" r="10" />, <g><circle cx="12" cy="9.4" r="3.3" /><path d="M5.6 18.4a6.8 6.8 0 0 1 12.8 0A9 9 0 0 1 12 21a9 9 0 0 1-6.4-2.6Z" /></g>);
export const PersonIcon = twoTone(<path d="M3.5 21a8.5 8.5 0 0 1 17 0 1 1 0 0 1-1 1h-15a1 1 0 0 1-1-1Z" />, <circle cx="12" cy="7" r="4.6" />);
export const PeopleIcon = twoTone(
  <g><circle cx="4.8" cy="8.2" r="2.6" /><circle cx="19.2" cy="8.2" r="2.6" /><path d="M1 17.4c0-2.8 1.6-4.8 3.9-4.8.9 0 1.6.3 2.2.7-1.2 1.3-1.9 3-2 4.9H1.8a.8.8 0 0 1-.8-.8ZM23 17.4c0-2.8-1.6-4.8-3.9-4.8-.9 0-1.6.3-2.2.7 1.2 1.3 1.9 3 2 4.9h3.3a.8.8 0 0 0 .8-.8Z" /></g>,
  <g><circle cx="12" cy="7.2" r="3.7" /><path d="M6 19.4C6 15.5 8.4 12.6 12 12.6s6 2.9 6 6.8a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1Z" /></g>,
);
export const LockIcon = twoTone(<path {...LINE} strokeWidth="2.6" strokeLinecap="butt" d="M7.6 11V7.6a4.4 4.4 0 0 1 8.8 0V11" />, <rect x="4.2" y="10" width="15.6" height="12" rx="2.6" />);
export const LinkIcon = twoTone(
  <path {...LINE} strokeWidth="2.6" d="M10.7 7.6 13 5.3a4 4 0 0 1 5.7 5.7L16.4 13.3" transform="translate(1.6 -1.2)" />,
  <g {...LINE} strokeWidth="2.6"><path d="M13.3 16.4 11 18.7A4 4 0 0 1 5.3 13L7.6 10.7" transform="translate(-1.6 1.2)" /><path d="m9.2 14.8 5.6-5.6" /></g>,
);
export const QrIcon = twoTone(
  <path fillRule="evenodd" d="M3 5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Zm2.5.5v3h3v-3ZM13 5a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2h-4a2 2 0 0 1-2-2Zm2.5.5v3h3v-3ZM3 15a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Zm2.5.5v3h3v-3Z" />,
  <path d="M13 13h3.2v3.2H13ZM17.8 13H21v3.2h-3.2ZM13 17.8h3.2V21H13ZM17.8 17.8H21V21h-3.2Z" />,
);
export const CardIcon = twoTone(<path d="M5 4a2 2 0 0 1 2-2h7l5 5v13a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2Z" />, <g><path {...LINE} strokeWidth="1.7" strokeLinecap="butt" d="M10 13.4v-1.6a2 2 0 0 1 4 0v1.6" /><rect x="8.2" y="13" width="7.6" height="5.6" rx="1.2" /></g>);
export const ServerIcon = twoTone(
  <rect x="2.5" y="13" width="19" height="7.6" rx="2.2" />,
  <path fillRule="evenodd" d="M4.7 3.4h14.6a2.2 2.2 0 0 1 2.2 2.2v3.2a2.2 2.2 0 0 1-2.2 2.2H4.7a2.2 2.2 0 0 1-2.2-2.2V5.6a2.2 2.2 0 0 1 2.2-2.2Zm12.6 2.7a1.15 1.15 0 1 0 0 2.3 1.15 1.15 0 0 0 0-2.3Z" />,
);
export const KeyIcon = twoTone(<path {...LINE} strokeWidth="2.8" d="m12 12 8-8M16.4 7.6l2.8 2.8" />, <path fillRule="evenodd" d="M8 10a6 6 0 1 1 0 12A6 6 0 0 1 8 10Zm0 4.2a1.8 1.8 0 1 0 0 3.6 1.8 1.8 0 0 0 0-3.6Z" />);
export const ClockIcon = twoTone(<circle cx="12" cy="12" r="10" />, <path {...LINE} strokeWidth="2.4" d="M12 6.8V12l3.4 2.2" />);
export const ProblemIcon = twoTone(<circle cx="12" cy="12" r="10" />, <g><path d="M10.7 6.4h2.6l-.4 7h-1.8Z" /><circle cx="12" cy="16.6" r="1.4" /></g>);
export const InfoIcon = twoTone(<circle cx="12" cy="12" r="10" />, <g><path d="M10.8 10.6h2.4v6.6h-2.4Z" /><circle cx="12" cy="7.6" r="1.4" /></g>);
export const WarningIcon = twoTone(<path d="M10.2 3.2a2.1 2.1 0 0 1 3.6 0l8 14.2a2.1 2.1 0 0 1-1.8 3.1H4a2.1 2.1 0 0 1-1.8-3.1Z" />, <g><path d="M10.7 8.2h2.6l-.4 5.6h-1.8Z" /><circle cx="12" cy="16.6" r="1.4" /></g>);
export const OfflineIcon = twoTone(<g {...LINE} strokeWidth="2.6"><path d="M2 9a14.5 14.5 0 0 1 20 0M5.4 12.8a9.6 9.6 0 0 1 13.2 0" /></g>, <g><circle cx="12" cy="18" r="2.1" /><path {...LINE} d="m3.5 3.5 17 17" /></g>);
export const CheckIcon = twoTone(<circle cx="12" cy="12" r="10" />, <path {...LINE} strokeWidth="2.4" d="m7.6 12.2 3 3 5.8-6.2" />);
export const CopyIcon = twoTone(<path d="M4 8a2 2 0 0 1 2-2h1.5v8.5a3 3 0 0 0 3 3H16V19a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2Z" />, <rect x="9" y="2.5" width="11.5" height="13.5" rx="2.2" />);
export const ReplyIcon = twoTone(<path d="M10 8.2h3.2c4.4 0 7.8 2.6 7.8 7 0 2-.8 3.7-1.8 4.8-.3.3-.9.1-.8-.4.4-3.4-1.4-5.4-5.2-5.4H10Z" />, <path d="M9 4.7c.7-.6 1.7-.1 1.7.8v11.4c0 .9-1 1.4-1.7.8l-6.5-5.7a1 1 0 0 1 0-1.6Z" />);
export const SmileIcon = twoTone(<circle cx="12" cy="12" r="10" />, <g><circle cx="8.6" cy="9.6" r="1.5" /><circle cx="15.4" cy="9.6" r="1.5" /><path {...LINE} strokeWidth="2" d="M7.8 14.4a5.2 5.2 0 0 0 8.4 0" /></g>);
export const PhotoIcon = twoTone(<rect x="2" y="3.5" width="20" height="17" rx="2.8" />, <g><circle cx="7.4" cy="8.8" r="1.9" /><path d="M4.4 17.6 8.3 13a.9.9 0 0 1 1.3 0l1.5 1.7 3.6-4.8a.9.9 0 0 1 1.4 0l4 6a1 1 0 0 1-.8 1.6H4.9a.5.5 0 0 1-.5-.4Z" /></g>);
export const PhotoOffIcon = twoTone(<rect x="2" y="3.5" width="20" height="17" rx="2.8" />, <path {...LINE} d="m3.5 3.5 17 17" />);
export const PollIcon = twoTone(<rect x="2.5" y="2.5" width="19" height="19" rx="2.8" />, <path {...LINE} strokeWidth="2.3" d="M6.8 7.6h6.4M6.8 12h10.4M6.8 16.4h3.6" />);
export const MicIcon = twoTone(<path {...LINE} strokeWidth="2.3" d="M5.4 11.2a6.6 6.6 0 0 0 13.2 0M12 18v3.2M8.8 21.4h6.4" />, <rect x="8.4" y="1.8" width="7.2" height="13" rx="3.6" />);
export const MicOffIcon = twoTone(<g><path {...LINE} strokeWidth="2.3" d="M5.4 11.2a6.6 6.6 0 0 0 13.2 0M12 18v3.2M8.8 21.4h6.4" /><rect x="8.4" y="1.8" width="7.2" height="13" rx="3.6" /></g>, <path {...LINE} d="m3.5 3.5 17 17" />);
export const TrashIcon = twoTone(<path d="M5 8h14l-.9 12a2.2 2.2 0 0 1-2.2 2H8.1a2.2 2.2 0 0 1-2.2-2Z" />, <path d="M9 2.8c.2-.5.6-.8 1.1-.8h3.8c.5 0 .9.3 1.1.8l.4.9h4a1.2 1.2 0 0 1 0 2.4H4.6a1.2 1.2 0 0 1 0-2.4h4Z" />);
export const BellIcon = twoTone(<path d="M12 2a6.6 6.6 0 0 0-6.6 6.6c0 4.2-1.3 5.8-2.2 7-.7.9-.1 2 1 2h15.6c1.1 0 1.7-1.1 1-2-.9-1.2-2.2-2.8-2.2-7A6.6 6.6 0 0 0 12 2Z" />, <path d="M8.8 19h6.4a3.2 3.2 0 0 1-6.4 0Z" />);
export const BrushIcon = twoTone(<path d="M9.2 12.6c2 .5 3.4 2 3.8 3.9.3 3-2.2 5.5-5.6 5.5H3.6c-1.1 0-1.4-1.4-.5-2 1-.7 1.4-1.6 1.5-3 .2-2.7 2.2-4.7 4.6-4.4Z" />, <path d="M20.9 2.4c1 .7 1.1 1.9.5 3l-6 8.9c-.7-1.7-2-3-3.8-3.6l6.5-7.8c.8-.9 1.9-1.1 2.8-.5Z" />);
export const GameIcon = twoTone(<path d="M7.5 6h9A5.5 5.5 0 0 1 22 11.5v3.7a2.9 2.9 0 0 1-5.3 1.6L15.3 15H8.7l-1.4 1.8A2.9 2.9 0 0 1 2 15.2V11.5A5.5 5.5 0 0 1 7.5 6Z" />, <g><path {...LINE} strokeWidth="2" d="M6 10.7h3.6M7.8 8.9v3.6" /><circle cx="15.2" cy="11.9" r="1.2" /><circle cx="17.6" cy="9.6" r="1.2" /></g>);
export const SidebarIcon = twoTone(<path d="M11 4h8a2.5 2.5 0 0 1 2.5 2.5v11A2.5 2.5 0 0 1 19 20h-8Z" />, <path fillRule="evenodd" d="M5 4h4.6v16H5a2.5 2.5 0 0 1-2.5-2.5v-11A2.5 2.5 0 0 1 5 4Zm.2 3v1.5h2V7Zm0 3.2v1.5h2v-1.5Z" />);
export const PlayIcon = twoTone(null, <path d="M7 4.3c0-1 1.1-1.6 2-1.1l11.3 7.7c.8.5.8 1.7 0 2.2L9 20.8c-.9.5-2-.1-2-1.1Z" />);
export const PauseIcon = twoTone(null, <g><rect x="5.5" y="3.5" width="4.8" height="17" rx="1.5" /><rect x="13.7" y="3.5" width="4.8" height="17" rx="1.5" /></g>);
export const StopIcon = twoTone(null, <rect x="4.5" y="4.5" width="15" height="15" rx="2.5" />);
export const DesktopIcon = twoTone(<path d="M4.5 3h15A2.5 2.5 0 0 1 22 5.5v9a2.5 2.5 0 0 1-2.5 2.5h-15A2.5 2.5 0 0 1 2 14.5v-9A2.5 2.5 0 0 1 4.5 3Z" />, <path d="M10 17h4l.6 2.6h1.9a1.2 1.2 0 0 1 0 2.4h-9a1.2 1.2 0 0 1 0-2.4h1.9Z" />);
