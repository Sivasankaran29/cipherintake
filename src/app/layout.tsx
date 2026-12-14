import type { Metadata } from "next";
import { Roboto } from "next/font/google";
import "./globals.css";
import { VaultProvider } from "@/lib/client/vault-context";

const roboto = Roboto({
  subsets: ["latin"],
  weight: ["400", "500", "700"],
  variable: "--font-roboto",
  display: "swap",
});

export const metadata: Metadata = {
  title: "CipherIntake — Post-Quantum Zero-Knowledge Compliance Portal",
  description:
    "Client-side Hybrid PQC (ML-KEM-768 + X25519, ML-DSA-65 + Ed25519) zero-knowledge document collection and verifiable compliance receipts.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={roboto.variable}>
      <body className="min-h-screen bg-[#f8f9fa] text-[#202124] antialiased selection:bg-[#d2e3fc] selection:text-[#174ea6]">
        <VaultProvider>{children}</VaultProvider>
      </body>
    </html>
  );
}
