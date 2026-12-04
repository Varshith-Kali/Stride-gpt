import { ImageResponse } from "next/og";

export const size = { width: 32, height: 32 };
export const contentType = "image/png";

export default function Icon() {
  return new ImageResponse(
    (
      <div
        style={{
          width: 32,
          height: 32,
          background: "#5A1216",
          borderRadius: 8,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        <svg
          width="22"
          height="22"
          viewBox="0 0 32 32"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
        >
          <path
            d="M16 2.5 L28 6.5 V15 C28 22 22.5 27.2 16 29.5 C9.5 27.2 4 22 4 15 V6.5 Z"
            stroke="#FFFFFF"
            strokeWidth="1.8"
            strokeLinejoin="round"
            fill="none"
          />
          <circle
            cx="16"
            cy="14.5"
            r="4.2"
            stroke="#E2C58C"
            strokeWidth="1.8"
            fill="none"
          />
          <path
            d="M19.1 17.6 L22 20.5"
            stroke="#E2C58C"
            strokeWidth="1.8"
            strokeLinecap="round"
          />
        </svg>
      </div>
    ),
    { ...size }
  );
}
