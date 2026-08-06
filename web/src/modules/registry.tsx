import {
  IconFolders,
  IconDeviceDesktop,
  IconScreenShare,
  IconNetwork,
  IconPuzzle,
  IconDatabase,
} from "@tabler/icons-react";

import type { ModuleDef } from "./types";
import { ProjectsPanel } from "./projects/ProjectsPanel";
import { InstancesPanel } from "./instances/InstancesPanel";
import { ScreenView } from "./screen/ScreenView";
import { NetworkPanel } from "./network/NetworkPanel";
import { PluginsPanel } from "./plugins/PluginsPanel";
import { ToolsPage } from "./tools/ToolsPage";

/**
 * THE feature registry. To add a feature: add one entry here pointing at your
 * module's panel. The sidebar + router are generated from this list.
 */
export const modules: ModuleDef[] = [
  {
    id: "projects",
    label: "Projects",
    path: "projects",
    icon: IconFolders,
    element: <ProjectsPanel />,
  },
  {
    id: "instances",
    label: "VMs",
    path: "instances",
    icon: IconDeviceDesktop,
    element: <InstancesPanel />,
  },
  {
    id: "screen",
    label: "Screen",
    path: "screen",
    icon: IconScreenShare,
    element: <ScreenView />,
  },
  {
    id: "network",
    label: "Network",
    path: "network",
    icon: IconNetwork,
    element: <NetworkPanel />,
  },
  {
    id: "tools",
    label: "Tools / Files",
    path: "tools",
    icon: IconDatabase,
    element: <ToolsPage />,
  },
  {
    id: "plugins",
    label: "Plugins",
    path: "plugins",
    icon: IconPuzzle,
    element: <PluginsPanel />,
  },
];
