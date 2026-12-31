// SPDX-License-Identifier: MIT
import React from "react";

export interface ToggleBrandIconProps {
  size?: number;
}

/** Toggle Option 4 brand icon (deep navy pill switch branching to emerald active & indigo fallback nodes). */
export function ToggleBrandIcon({ size = 32 }: ToggleBrandIconProps): React.JSX.Element {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      width={size}
      height={size}
      fill="none"
      role="img"
      aria-label="Toggle Icon"
    >
      <defs>
        <linearGradient id="toggle-ex-bg" x1="4" y1="4" x2="60" y2="60" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#121A32" />
          <stop offset="100%" stopColor="#090D1A" />
        </linearGradient>
        <linearGradient id="toggle-ex-pill" x1="8" y1="23" x2="30" y2="41" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#4F46E5" />
          <stop offset="100%" stopColor="#06B6D4" />
        </linearGradient>
        <linearGradient id="toggle-ex-b1" x1="27" y1="31" x2="50" y2="17" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#06B6D4" />
          <stop offset="100%" stopColor="#10B981" />
        </linearGradient>
        <linearGradient id="toggle-ex-b2" x1="27" y1="33" x2="50" y2="47" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#4F46E5" />
          <stop offset="100%" stopColor="#818CF8" />
        </linearGradient>
      </defs>
      <rect x="2" y="2" width="60" height="60" rx="15" fill="url(#toggle-ex-bg)" />
      <rect x="2.5" y="2.5" width="59" height="59" rx="14.5" stroke="#FFFFFF" strokeOpacity="0.11" />
      <path d="M27.5 33.8C36 33.8 36.8 46.5 45.5 46.5" stroke="url(#toggle-ex-b2)" strokeWidth="3.2" strokeLinecap="round" />
      <path d="M27.5 30.2C36 30.2 36.8 17.5 45.5 17.5" stroke="url(#toggle-ex-b1)" strokeWidth="3.8" strokeLinecap="round" />
      <rect x="8.5" y="23" width="22" height="18" rx="9" fill="url(#toggle-ex-pill)" />
      <circle cx="21.5" cy="32" r="5.3" fill="#FFFFFF" />
      <circle cx="21.5" cy="32" r="1.9" fill="#06B6D4" />
      <circle cx="50.5" cy="17.5" r="7.5" fill="#10B981" fillOpacity="0.20" />
      <circle cx="50.5" cy="17.5" r="5.2" fill="#10B981" />
      <circle cx="50.5" cy="17.5" r="2.1" fill="#FFFFFF" />
      <circle cx="50.5" cy="46.5" r="5" fill="#0E1529" stroke="#818CF8" strokeWidth="2.8" />
    </svg>
  );
}
