import type { Metadata } from "next";
import "./globals.css";
import { VaultProvider } from "@/lib/client/vault-context";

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
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#090d16] text-slate-100 antialiased selection:bg-emerald-500/30 selection:text-emerald-200">
        <VaultProvider>{children}</VaultProvider>
      </body>
    </html>
  );
}
