export function BrandMark({
  className = "w-7 h-7",
  mono = false,
  variant,
}: {
  className?: string;
  mono?: boolean;
  variant?: "brand" | "brand-on-light" | "mono" | "current";
}) {
  const resolvedVariant = variant ?? (mono ? "mono" : "current");

  const outerStroke =
    resolvedVariant === "brand" || resolvedVariant === "mono"
      ? "#FFFFFF"
      : resolvedVariant === "brand-on-light"
        ? "#7A1C21"
        : "currentColor";

  const irisStroke =
    resolvedVariant === "brand"
      ? "#E2C58C"
      : resolvedVariant === "brand-on-light"
        ? "#C29A5B"
        : resolvedVariant === "mono"
          ? "#FFFFFF"
          : "currentColor";

  const pupilFill =
    resolvedVariant === "brand"
      ? "#E2C58C"
      : resolvedVariant === "brand-on-light"
        ? "#7A1C21"
        : resolvedVariant === "mono"
          ? "#FFFFFF"
          : "currentColor";

  return (
    <svg
      className={className}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      <path
        d="M2.5 16C5.6 9.8 10.4 6.5 16 6.5C21.6 6.5 26.4 9.8 29.5 16C26.4 22.2 21.6 25.5 16 25.5C10.4 25.5 5.6 22.2 2.5 16Z"
        stroke={outerStroke}
        strokeWidth="2.1"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle
        cx="16"
        cy="16"
        r="5.2"
        stroke={irisStroke}
        strokeWidth="2"
      />
      <circle cx="16" cy="16" r="2.2" fill={pupilFill} />
      <circle cx="18.2" cy="13.8" r="1" fill={outerStroke} />
    </svg>
  );
}
