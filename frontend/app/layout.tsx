import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "AI Repository Threat Scanner",
  description: "Find out what a repository does behind your back before you run it",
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
