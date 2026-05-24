import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "AI GitHub Security Reviewer",
  description: "LLM-powered security review for public GitHub repositories",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
