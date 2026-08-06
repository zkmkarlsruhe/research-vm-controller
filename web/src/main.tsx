import React from "react";
import ReactDOM from "react-dom/client";
import { MantineProvider, createTheme } from "@mantine/core";
import { Notifications } from "@mantine/notifications";
import { QueryClientProvider } from "@tanstack/react-query";
import {
  createBrowserRouter,
  Navigate,
  RouterProvider,
} from "react-router-dom";

import "@mantine/core/styles.css";
import "@mantine/notifications/styles.css";
import "@mantine/dropzone/styles.css";

import { queryClient } from "./lib/queryClient";
import { AppLayout } from "./components/AppLayout";
import { ProjectsList } from "./modules/projects/ProjectsList";
import { ProjectLayout } from "./modules/projects/ProjectLayout";
import { NotesTab } from "./modules/projects/NotesTab";
import { UploadsTab } from "./modules/projects/UploadsTab";
import { DataLinkTab } from "./modules/projects/DataLinkTab";
import { FilesTab } from "./modules/projects/FilesTab";
import { WbcTab } from "./modules/projects/WbcTab";
import { PluginsTab } from "./modules/projects/PluginsTab";
import { AccessTokensTab } from "./modules/projects/AccessTokensTab";
import { MembersTab } from "./modules/projects/MembersTab";
import { ProjectIndex, StartFlow } from "./modules/drive/StartFlow";
import { AnalysisTab } from "./modules/drive/AnalysisTab";
import { HelpersTab } from "./modules/drive/HelpersTab";
import { BundlesTab } from "./modules/drive/BundlesTab";
import { SavepointsTab } from "./modules/drive/SavepointsTab";
import { VmDetail } from "./modules/vm/VmDetail";
import { ControlPanel } from "./modules/vm/ControlPanel";
import { ToolsPage } from "./modules/tools/ToolsPage";
import { PluginsPanel } from "./modules/plugins/PluginsPanel";
import { BugReports } from "./modules/bugs/BugReports";
import { installBreadcrumbErrorHooks } from "./lib/breadcrumbs";

// install the global console-error / unhandled-rejection breadcrumb hooks once,
// so a bug report's trail includes client errors (research/35 v1).
installBreadcrumbErrorHooks();

const router = createBrowserRouter([
  {
    path: "/",
    element: <AppLayout />,
    children: [
      { index: true, element: <Navigate to="/projects" replace /> },
      { path: "projects", element: <ProjectsList /> },
      {
        path: "projects/:pid",
        element: <ProjectLayout />,
        children: [
          // young artwork (intake/analysis, no VMs) -> the start flow IS the
          // project page; afterwards the VMs grid, with the flow under /start.
          { index: true, element: <ProjectIndex /> },
          { path: "start", element: <StartFlow /> },
          { path: "analysis", element: <AnalysisTab /> },
          { path: "helpers", element: <HelpersTab /> },
          { path: "bundles", element: <BundlesTab /> },
          { path: "savepoints", element: <SavepointsTab /> },
          { path: "vm/:iid", element: <VmDetail /> },
          { path: "notes", element: <NotesTab /> },
          { path: "uploads", element: <UploadsTab /> },
          { path: "datalink", element: <DataLinkTab /> },
          { path: "files", element: <FilesTab /> },
          { path: "wbc", element: <WbcTab /> },
          { path: "plugins", element: <PluginsTab /> },
          { path: "access-tokens", element: <AccessTokensTab /> },
          { path: "members", element: <MembersTab /> },
        ],
      },
      { path: "tools", element: <ToolsPage /> },
      { path: "plugins", element: <PluginsPanel /> },
      { path: "bug-reports", element: <BugReports /> },
    ],
  },
  // Second-screen "present mode": controls-only panel, opened in its own window
  // via window.open. Sits OUTSIDE AppLayout so the popped-out window has no nav
  // chrome — just the instance controls for monitor 2.
  { path: "/instances/:iid/panel", element: <ControlPanel /> },
]);

// Navy dark theme — the conservation workbench reads as a dark "instrument
// panel", not a white document. Override Mantine's neutral-gray `dark` scale
// with navy blues: dark[7] is the body background, dark[6] surfaces/cards/inputs,
// dark[4] borders, dark[0..3] the light text on top. primaryColor=indigo accent.
const theme = createTheme({
  primaryColor: "indigo",
  colors: {
    dark: [
      "#c3ccea", // 0 — primary text
      "#a7b2d8", // 1
      "#8593c1", // 2 — dimmed text
      "#5f6fa1", // 3
      "#415084", // 4 — borders
      "#2b3a66", // 5
      "#1d2a4e", // 6 — surfaces (cards, inputs, header)
      "#152039", // 7 — body background (navy)
      "#0e1729", // 8
      "#080f1e", // 9 — deepest
    ],
  },
});

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <MantineProvider
      theme={theme}
      defaultColorScheme="dark"
      forceColorScheme="dark"
    >
      <Notifications position="top-right" />
      <QueryClientProvider client={queryClient}>
        <RouterProvider router={router} />
      </QueryClientProvider>
    </MantineProvider>
  </React.StrictMode>,
);
