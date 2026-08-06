import type { ComponentType, ReactNode } from "react";

/**
 * A feature module. Adding a feature = create a folder under src/modules/,
 * export a ModuleDef, and register it in registry.tsx. Nothing else to wire.
 */
export interface ModuleDef {
  id: string;
  label: string;
  path: string; // route path (under the app root)
  icon?: ComponentType<{ size?: number | string }>;
  element: ReactNode; // the panel rendered for this route
  nav?: boolean; // show in the sidebar (default true)
}
