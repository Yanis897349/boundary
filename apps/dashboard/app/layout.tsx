import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Boundary Audit Dashboard",
  description: "Local MCP firewall audit dashboard"
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}

