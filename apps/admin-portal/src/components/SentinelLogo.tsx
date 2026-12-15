import React from "react";

interface SentinelLogoProps {
  className?: string;
  darkSurface?: boolean;
}

/**
 * Sentinel Access Control (v2) Prism Shield Logo
 * Exact brand palette: Cobalt (#2563EB) -> Violet (#7C3AED), Mint (#10B981 -> #059669), Obsidian (#0F172A)
 */
export const SentinelLogo: React.FC<SentinelLogoProps> = ({
  className = "w-7 h-7",
  darkSurface = true
}) => {
  const idPrefix = React.useId().replace(/:/g, "");
  const cobaltId = `${idPrefix}-cobalt`;
  const mintId = `${idPrefix}-mint`;

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={cobaltId} x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#3B82F6" />
          <stop offset="100%" stopColor="#8B5CF6" />
        </linearGradient>
        <linearGradient id={mintId} x1="28" y1="32" x2="56" y2="48" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#34D399" />
          <stop offset="100%" stopColor="#059669" />
        </linearGradient>
      </defs>
      <polygon
        points="32,4 56,18 56,46 32,60 8,46 8,18"
        fill={darkSurface ? "#0F172A" : "#F8FAFC"}
        stroke={`url(#${cobaltId})`}
        strokeWidth="3.5"
        strokeLinejoin="round"
      />
      <polygon points="32,10 14,20.5 14,43.5 32,54 32,32" fill="#2563EB" fillOpacity="0.22" />
      <polygon points="32,10 50,20.5 50,43.5 32,54 32,32" fill="#7C3AED" fillOpacity="0.22" />
      <path
        d="M32 10V32M32 32L14 20.5M32 32L50 20.5"
        stroke={`url(#${cobaltId})`}
        strokeWidth="2.5"
        strokeLinecap="round"
      />
      <path d="M32 32L47 41" stroke={`url(#${mintId})`} strokeWidth="3.5" strokeLinecap="round" />
      <path
        d="M32 32L17 41"
        stroke={darkSurface ? "#94A3B8" : "#0F172A"}
        strokeWidth="2.5"
        strokeLinecap="round"
        strokeOpacity="0.8"
      />
      <circle cx="32" cy="32" r="5.5" fill={`url(#${cobaltId})`} stroke={darkSurface ? "#0F172A" : "#FFFFFF"} strokeWidth="2" />
      <circle cx="47" cy="41" r="3.5" fill="#10B981" />
      <circle cx="17" cy="41" r="2.8" fill={darkSurface ? "#94A3B8" : "#0F172A"} />
    </svg>
  );
};
