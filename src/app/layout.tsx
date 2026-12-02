import type { Metadata } from "next";
import type { ReactNode } from "react";
import { Inter, JetBrains_Mono, Space_Grotesk } from "next/font/google";
import "./globals.css";
import { Toaster } from "@/components/ui/sonner";

const inter = Inter({
  variable: "--font-sans",
  subsets: ["latin"],
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  variable: "--font-mono",
  subsets: ["latin"],
  display: "swap",
});

const spaceGrotesk = Space_Grotesk({
  variable: "--font-display",
  subsets: ["latin"],
  weight: ["500", "600", "700"],
  display: "swap",
});

export const metadata: Metadata = {
  title: "Threat Lens | AI-Powered Threat Modeling",
  description:
    "AI-powered threat modeling tool for generating STRIDE threat models, mitigations, safety metrics, and data flow diagrams.",
  keywords: [
    "Threat Lens",
    "STRIDE",
    "threat modeling",
    "security",
    "AI",
    "mitigations",
    "safety metrics",
    "data flow diagram",
    "OWASP",
    "MITRE ATT&CK",
    "cybersecurity",
  ],
  authors: [{ name: "Threat Lens" }],
  openGraph: {
    title: "Threat Lens | AI-Powered Threat Modeling",
    description:
      "Modern, Apple-inspired AI threat modeling tool. Generate threat models, mitigations, safety metrics, and data flow diagrams.",
    type: "website",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: ReactNode;
}>) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body
        className={`${inter.variable} ${jetbrainsMono.variable} ${spaceGrotesk.variable} font-sans antialiased bg-background text-foreground`}
      >
        {children}
        <Toaster />
      </body>
    </html>
  );
}
