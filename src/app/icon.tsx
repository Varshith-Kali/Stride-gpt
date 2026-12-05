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
          background: "linear-gradient(145deg, #6A161B 0%, #5A1216 55%, #3D0C0F 100%)",
          borderRadius: 9,
          border: "1px solid rgba(226, 197, 140, 0.35)",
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
            d="M2.5 16C5.6 9.8 10.4 6.5 16 6.5C21.6 6.5 26.4 9.8 29.5 16C26.4 22.2 21.6 25.5 16 25.5C10.4 25.5 5.6 22.2 2.5 16Z"
            stroke="#FFFFFF"
            strokeWidth="2.2"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <circle
            cx="16"
            cy="16"
            r="5.2"
            stroke="#E2C58C"
            strokeWidth="2.1"
          />
          <circle cx="16" cy="16" r="2.2" fill="#E2C58C" />
          <circle cx="18.2" cy="13.8" r="1" fill="#FFFFFF" />
        </svg>
      </div>
    ),
    { ...size }
  );
}
