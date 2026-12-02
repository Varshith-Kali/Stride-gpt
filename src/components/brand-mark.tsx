export function BrandMark({
  className = "w-7 h-7",
  mono = false,
}: {
  className?: string;
  mono?: boolean;
}) {
  const fill = mono ? "#fff" : "currentColor";
  return (
    <svg
      className={className}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      <path
        d="M16 2.5 L28 6.5 V15 C28 22 22.5 27.2 16 29.5 C9.5 27.2 4 22 4 15 V6.5 Z"
        stroke={fill}
        strokeWidth="1.6"
        strokeLinejoin="round"
        fill="none"
      />
      <circle
        cx="16"
        cy="14.5"
        r="4.2"
        stroke={fill}
        strokeWidth="1.8"
        fill="none"
      />
      <path
        d="M19.1 17.6 L22 20.5"
        stroke={fill}
        strokeWidth="1.8"
        strokeLinecap="round"
      />
    </svg>
  );
}
