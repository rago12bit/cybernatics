import type { Metadata } from "next";
import { AppShell } from "@/components/shell/AppShell";
import { ProjectsList } from "@/components/ProjectsList";
import { TokenGate } from "@/components/TokenGate";

export const metadata: Metadata = { title: "Projects · Sekurova" };

export default function Page() {
  return (
    <TokenGate>
      <AppShell crumbs={[{ label: "Projects" }]} eyebrow="Projects" title="Your projects">
        <ProjectsList />
      </AppShell>
    </TokenGate>
  );
}
