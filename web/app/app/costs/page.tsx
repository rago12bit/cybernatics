import type { Metadata } from "next";
import { AppShell } from "@/components/shell/AppShell";
import { CostDashboard } from "@/components/CostDashboard";
import { TokenGate } from "@/components/TokenGate";

export const metadata: Metadata = { title: "Costs · Sekurova" };

export default function Page() {
  return (
    <TokenGate>
      <AppShell crumbs={[{ label: "Costs" }]} eyebrow="Costs" title="What scanning costs">
        <CostDashboard />
      </AppShell>
    </TokenGate>
  );
}
