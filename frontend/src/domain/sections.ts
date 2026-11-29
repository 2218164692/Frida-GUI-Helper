/**
 * Sidebar navigation catalog. One list drives the sidebar rows and the workbench
 * header's context label, so a new section is data, not plumbing.
 *
 * Pure data in `domain/`: the workbench store owns the selected section, so the
 * store cannot import from `components/` (docs/ARCHITECTURE.md §7.1).
 */

export type SectionId = "profiles" | "targets" | "scripts";

export interface SidebarSection {
  id: SectionId;
  label: string;
  summary: string;
}

export const SIDEBAR_SECTIONS: readonly SidebarSection[] = [
  { id: "profiles", label: "Profiles", summary: "Saved run configurations" },
  { id: "targets", label: "Targets", summary: "Processes and installed apps" },
  { id: "scripts", label: "Script Hub", summary: "Templates · local · CodeShare" }
];

export function sectionLabel(id: SectionId): string {
  return SIDEBAR_SECTIONS.find((section) => section.id === id)?.label ?? "Targets";
}
