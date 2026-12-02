import type { JSX } from "preact";

export type IconName =
  | "dashboard"
  | "apps"
  | "database"
  | "catalog"
  | "backup"
  | "alert"
  | "plug"
  | "settings"
  | "terminal"
  | "logs"
  | "globe"
  | "lock"
  | "folder"
  | "clock"
  | "sun"
  | "moon"
  | "logout"
  | "plus"
  | "trash"
  | "play"
  | "stop"
  | "refresh"
  | "rocket"
  | "copy"
  | "check"
  | "menu"
  | "close"
  | "external"
  | "back"
  | "shield"
  | "server"
  | "key"
  | "chevronDown"
  | "chevronUp"
  | "search"
  | "moreVertical"
  | "user"
  | "users"
  | "qr"
  | "eye";

const PATHS: Record<IconName, string> = {
  dashboard: "M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z",
  apps: "M4 6a2 2 0 012-2h12a2 2 0 012 2v12a2 2 0 01-2 2H6a2 2 0 01-2-2V6zm4 3h8m-8 4h5",
  database:
    "M12 4c4.4 0 8 1.3 8 3s-3.6 3-8 3-8-1.3-8-3 3.6-3 8-3zm8 5v4c0 1.7-3.6 3-8 3s-8-1.3-8-3V9m16 6v4c0 1.7-3.6 3-8 3s-8-1.3-8-3v-4",
  catalog: "M4 4h7v7H4V4zm9 0h7v7h-7V4zM4 13h7v7H4v-7zm9 4h7m-3.5-3.5v7",
  backup: "M12 3v12m0 0l-4-4m4 4l4-4M4 17v2a2 2 0 002 2h12a2 2 0 002-2v-2",
  alert: "M12 9v4m0 4h.01M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z",
  plug: "M12 2v6m-4-6v6m-2 0h12v4a6 6 0 01-12 0V8zm6 10v4",
  settings:
    "M12 15a3 3 0 100-6 3 3 0 000 6zm7.4-2.5l1.6-1.1-1.6-2.8-1.9.3a6 6 0 00-1.4-1.4l.3-1.9-2.8-1.6-1.1 1.6a6 6 0 00-2 0L9.4 4 6.6 5.6l.3 1.9a6 6 0 00-1.4 1.4l-1.9-.3L2 11.4l1.6 1.1a6 6 0 000 2L2 15.6l1.6 2.8 1.9-.3a6 6 0 001.4 1.4l-.3 1.9 2.8 1.6 1.1-1.6a6 6 0 002 0l1.1 1.6 2.8-1.6-.3-1.9a6 6 0 001.4-1.4l1.9.3 1.6-2.8-1.6-1.1a6 6 0 000-2z",
  terminal: "M4 6l6 5-6 5M12 17h8",
  logs: "M5 6h14M5 10h14M5 14h9M5 18h11",
  globe:
    "M12 2a10 10 0 100 20 10 10 0 000-20zm0 0c2.8 2.8 4 6.2 4 10s-1.2 7.2-4 10c-2.8-2.8-4-6.2-4-10s1.2-7.2 4-10zM2.5 12h19",
  lock: "M6 10V7a6 6 0 1112 0v3m-13 0h14v10H5V10z",
  folder: "M3 7a2 2 0 012-2h4l2 2h8a2 2 0 012 2v8a2 2 0 01-2 2H5a2 2 0 01-2-2V7z",
  clock: "M12 6v6l4 2m6-2a10 10 0 11-20 0 10 10 0 0120 0z",
  sun: "M12 4V2m0 20v-2m8-8h2M2 12h2m13.7-5.7l1.4-1.4M4.9 19.1l1.4-1.4m0-11.4L4.9 4.9m14.2 14.2l-1.4-1.4M12 16a4 4 0 100-8 4 4 0 000 8z",
  moon: "M20.3 14.4A8.5 8.5 0 019.6 3.7a8.5 8.5 0 1010.7 10.7z",
  logout: "M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4m7 14l5-5-5-5m5 5H9",
  plus: "M12 5v14m-7-7h14",
  trash: "M4 7h16m-10 4v6m4-6v6M6 7l1 13a2 2 0 002 2h6a2 2 0 002-2l1-13M9 7V4a1 1 0 011-1h4a1 1 0 011 1v3",
  play: "M6 4l14 8-14 8V4z",
  stop: "M6 6h12v12H6z",
  refresh: "M21 12a9 9 0 11-2.6-6.4M21 4v5h-5",
  rocket: "M14 4c3 0 6 3 6 6-3 4-7 7-11 7l-4 4-1-5c0-4 3-8 7-11zm-5 9l4 4",
  copy: "M8 8h12v12H8V8zm-4 8V5a1 1 0 011-1h11",
  check: "M5 13l4 4L19 7",
  menu: "M4 6h16M4 12h16M4 18h16",
  close: "M6 6l12 12M18 6L6 18",
  external: "M14 4h6v6m0-6L10 14m-6-4v9a1 1 0 001 1h9",
  back: "M19 12H5m6-6l-6 6 6 6",
  shield: "M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3z",
  server:
    "M4 6a2 2 0 012-2h12a2 2 0 012 2v4a2 2 0 01-2 2H6a2 2 0 01-2-2V6zm0 10a2 2 0 012-2h12a2 2 0 012 2v2a2 2 0 01-2 2H6a2 2 0 01-2-2v-2zm4-8h.01M8 17h.01",
  key: "M15 7a4 4 0 11-3.4 6.1L7 17.7V20H4.5v-2.5H2v-2.2l6.2-6.2A4 4 0 0115 7z",
  chevronDown: "M6 9l6 6 6-6",
  chevronUp: "M18 15l-6-6-6 6",
  search: "M11 19a8 8 0 100-16 8 8 0 000 16zm10 2l-4.35-4.35",
  moreVertical:
    "M12 5.5a.5.5 0 110-1 .5.5 0 010 1zm0 6.5a.5.5 0 110-1 .5.5 0 010 1zm0 6.5a.5.5 0 110-1 .5.5 0 010 1z",
  user: "M20 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2m8-10a4 4 0 100-8 4 4 0 000 8z",
  users:
    "M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2m8-10a4 4 0 100-8 4 4 0 000 8zm14 10v-2a4 4 0 00-3-3.87m-4-12a4 4 0 010 7.75",
  qr: "M3 3h7v7H3V3zm11 0h7v7h-7V3zM3 14h7v7H3v-7zm11 0h3v3h-3v-3zm4 4h3v3h-3v-3zm-4 3h3m4-7v3",
  eye: "M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8zm11 3a3 3 0 100-6 3 3 0 000 6z",
};

export function Icon({
  name,
  size = 16,
  class: classProp,
  className,
}: {
  name: IconName;
  size?: number;
  class?: string;
  className?: string;
}): JSX.Element {
  const cls = classProp || className;
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.85}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      class={cls}
      style={{ flexShrink: 0 }}
    >
      <path d={PATHS[name]} />
    </svg>
  );
}

/** Ícone monocromático oficial do GitHub para botões OAuth e badges de identidade. */
export function GitHubIcon({ size = 16, class: classProp }: { size?: number; class?: string }): JSX.Element {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden="true"
      class={classProp}
      style={{ flexShrink: 0 }}
    >
      <path d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z" />
    </svg>
  );
}

/** Ícone monocromático do Google para botões OAuth e badges de identidade. */
export function GoogleIcon({ size = 16, class: classProp }: { size?: number; class?: string }): JSX.Element {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="currentColor"
      aria-hidden="true"
      class={classProp}
      style={{ flexShrink: 0 }}
    >
      <path d="M21.805 10.023H12.2v3.955h5.523c-.239 1.271-.965 2.348-2.056 3.073v2.553h3.326c1.946-1.792 3.068-4.432 3.068-7.554 0-.695-.063-1.366-.256-2.027z" />
      <path d="M12.2 22c2.77 0 5.095-.918 6.793-2.487l-3.326-2.553c-.918.615-2.094.98-3.467.98-2.665 0-4.922-1.8-5.73-4.219H3.034v2.634C4.723 19.708 8.192 22 12.2 22z" />
      <path d="M6.47 13.721A5.97 5.97 0 016.158 12c0-.597.103-1.178.312-1.721V7.645H3.034A9.97 9.97 0 002 12c0 1.613.386 3.139 1.034 4.355l3.436-2.634z" />
      <path d="M12.2 6.06c1.506 0 2.858.518 3.922 1.535l2.942-2.942C17.29 3.001 14.965 2 12.2 2 8.192 2 4.723 4.292 3.034 7.645l3.436 2.634c.808-2.419 3.065-4.219 5.73-4.219z" />
    </svg>
  );
}
