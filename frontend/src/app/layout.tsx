import type { Metadata } from "next";
import { Space_Grotesk, Chakra_Petch, JetBrains_Mono } from "next/font/google";
import AppShell from "@/components/AppShell";
import "./globals.css";

// Geometric sans for body + headings — distinctive, not Inter.
const grotesk = Space_Grotesk({
  subsets: ["latin"],
  variable: "--font-sans",
  weight: ["400", "500", "600", "700"],
});

// Expressive, angular display for the wordmark, eyebrows, and hero.
const chakra = Chakra_Petch({
  subsets: ["latin"],
  variable: "--font-display",
  weight: ["500", "600", "700"],
});

const mono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-mono",
});

export const metadata: Metadata = {
  title: "NOMARCH — Autonomous Windows Compliance",
  description:
    "Guardrailed AI that generates, verifies, and self-heals Windows security baselines across your entire fleet.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      className={`${grotesk.variable} ${chakra.variable} ${mono.variable}`}
    >
      <body>
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
