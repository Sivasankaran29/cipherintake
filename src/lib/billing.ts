/** Plan catalogue + helpers. Safe to import from client and server code. */
export type PlanId = "FREE" | "PRO";

const GB = 1024 * 1024 * 1024;

export interface PlanDef {
  id: PlanId;
  name: string;
  priceUsd: number;
  storageBytes: number;
  features: string[];
}

export const FREE_STORAGE_BYTES = 1 * GB;
export const PRO_PERIOD_DAYS = 30;

export function getPlans(): PlanDef[] {
  const proGb = Number(process.env.BILLING_PRO_STORAGE_GB) || 100;
  return [
    {
      id: "FREE",
      name: "Free",
      priceUsd: 0,
      storageBytes: FREE_STORAGE_BYTES,
      features: [
        "1 GB encrypted storage",
        "Unlimited client portal links",
        "Post-quantum signed receipts",
        "Public receipt verifier",
      ],
    },
    {
      id: "PRO",
      name: "Pro",
      priceUsd: 20,
      storageBytes: proGb * GB,
      features: [
        `${proGb} GB encrypted storage`,
        "Everything in Free",
        "Priority support",
        "Staff reviewers & audit exports",
      ],
    },
  ];
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}
