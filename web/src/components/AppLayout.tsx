import {
  Anchor,
  AppShell,
  Badge,
  Button,
  Divider,
  Group,
  Menu,
  Modal,
  NavLink,
  Stack,
  Text,
  Title,
} from "@mantine/core";
import { useDisclosure } from "@mantine/hooks";
import {
  IconFolders,
  IconPuzzle,
  IconTool,
  IconUser,
  IconChevronDown,
  IconInfoCircle,
  IconBug,
} from "@tabler/icons-react";
import { useQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import { NavLink as RouterLink, Outlet, useLocation } from "react-router-dom";

import { Logo } from "./Logo";
import { get } from "../lib/api";
import { isAdminRole, useAuthActions, useMe } from "../lib/auth";
import { recordRoute } from "../lib/breadcrumbs";
import { ReportBug } from "../modules/bugs/ReportBug";

const ROLE_COLOR: Record<string, string> = {
  owner: "grape",
  admin: "blue",
  researcher: "teal",
};

const PRODUCT_NAME = "Research VM Controller";
const TAGLINE = "born-digital-art conservation workbench";
const AUTHOR = "Marc Schütze";
const ORG = "ZKM — Zentrum für Kunst und Medientechnologie, Karlsruhe";
const LICENSE = "MIT";
const REPO = "https://github.com/zkmkarlsruhe/research-vm-controller";

type Version = { name: string; version: string };

// Real version from the FastAPI app metadata (GET /api/v1/version); falls back
// to the known app version so the footer always renders something sensible.
const useVersion = () =>
  useQuery({
    queryKey: ["version"],
    queryFn: () => get<Version>("/api/v1/version"),
    staleTime: Infinity,
  });

// Identity + role are read-only here — they come solely from Authentik. The menu only
// offers a real sign-out (no in-app role switching).
function UserMenu() {
  const me = useMe();
  const { logout } = useAuthActions();
  const u = me.data;
  return (
    <Menu shadow="md" width={180}>
      <Menu.Target>
        <Button
          variant="default"
          leftSection={<IconUser size={16} />}
          rightSection={<IconChevronDown size={14} />}
        >
          {u?.username ?? "…"}{" "}
          {u && (
            <Badge ml="xs" size="sm" color={ROLE_COLOR[u.role]}>
              {u.role}
            </Badge>
          )}
        </Button>
      </Menu.Target>
      <Menu.Dropdown>
        <Menu.Item color="red" onClick={() => logout()}>
          Sign out
        </Menu.Item>
      </Menu.Dropdown>
    </Menu>
  );
}

function AboutModal({
  opened,
  onClose,
  version,
}: {
  opened: boolean;
  onClose: () => void;
  version?: string;
}) {
  return (
    <Modal opened={opened} onClose={onClose} title="About" centered size="md">
      <Stack gap="sm">
        <Group gap="sm" wrap="nowrap">
          <Logo size={40} />
          <div>
            <Group gap={6} wrap="nowrap" align="center">
              <Text fw={600}>{PRODUCT_NAME}</Text>
              <Badge size="xs" variant="outline" radius="sm" tt="uppercase">
                alpha
              </Badge>
            </Group>
            <Text size="sm" c="dimmed">
              {TAGLINE}
            </Text>
          </div>
        </Group>
        <Divider />
        <Text size="sm">
          A research workbench for the conservation of born-digital and
          software-based art — provisioning, running and inspecting virtual
          machines that preserve legacy software environments.
        </Text>
        <div>
          <Text size="sm" fw={500}>
            Head researcher
          </Text>
          <Text size="sm">{AUTHOR}</Text>
          <Text size="sm" c="dimmed">
            {ORG}
          </Text>
        </div>
        <Divider />
        <Text size="xs" c="dimmed">
          ZKM Open Source · Version {version ?? "0.1.0"} · {LICENSE} License · ©{" "}
          {AUTHOR} @ ZKM ·{" "}
          <Anchor href={REPO} target="_blank" rel="noopener" inherit>
            Source
          </Anchor>
        </Text>
      </Stack>
    </Modal>
  );
}

function SidebarFooter({ version }: { version?: string }) {
  return (
    <Stack gap={2} px="xs" pb="xs" mt="auto">
      <Divider mb={4} />
      <Text size="xs" c="dimmed">
        v{version ?? "0.1.0"} · {LICENSE}
      </Text>
      <Text size="xs" c="dimmed">
        © {AUTHOR} · ZKM
      </Text>
    </Stack>
  );
}

export function AppLayout() {
  const me = useMe();
  const loc = useLocation();
  const admin = isAdminRole(me.data?.role);
  const ver = useVersion();
  const [aboutOpen, about] = useDisclosure(false);

  // record every route change into the breadcrumb trail (research/35 v1) so a
  // bug report can show how the user navigated to where the problem happened.
  useEffect(() => {
    recordRoute(loc.pathname);
  }, [loc.pathname]);

  return (
    <AppShell
      header={{ height: 54 }}
      navbar={{ width: 230, breakpoint: "sm" }}
      padding="md"
    >
      <AppShell.Header>
        <Group h="100%" px="md" justify="space-between" wrap="nowrap">
          <Group gap="xs" wrap="nowrap">
            <Logo size={26} />
            <div>
              <Group gap={6} wrap="nowrap" align="center">
                <Title order={5} lh={1.1}>
                  {PRODUCT_NAME}
                </Title>
                <Badge size="xs" variant="outline" radius="sm" tt="uppercase">
                  alpha
                </Badge>
              </Group>
              <Text size="xs" c="dimmed" lh={1.1}>
                {TAGLINE}
              </Text>
            </div>
          </Group>
          <Group gap="xs" wrap="nowrap">
            <ReportBug />
            <UserMenu />
          </Group>
        </Group>
      </AppShell.Header>

      <AppShell.Navbar p="xs">
        <NavLink
          component={RouterLink}
          to="/projects"
          label="Projects"
          active={loc.pathname.startsWith("/projects")}
          leftSection={<IconFolders size={18} />}
        />
        <NavLink
          component={RouterLink}
          to="/tools"
          label="Tools"
          active={loc.pathname.startsWith("/tools")}
          leftSection={<IconTool size={18} />}
        />
        {admin && (
          <NavLink
            component={RouterLink}
            to="/plugins"
            label="Plugins / Tools"
            active={loc.pathname.startsWith("/plugins")}
            leftSection={<IconPuzzle size={18} />}
          />
        )}
        {admin && (
          <NavLink
            component={RouterLink}
            to="/bug-reports"
            label="Bug Reports"
            active={loc.pathname.startsWith("/bug-reports")}
            leftSection={<IconBug size={18} />}
          />
        )}

        <Stack gap={4} mt="auto">
          <Text size="xs" c="dimmed" px="xs">
            {me.data ? `${me.data.username} · ${me.data.role}` : ""}
          </Text>
          <Anchor
            component="button"
            type="button"
            size="xs"
            c="dimmed"
            px="xs"
            ta="left"
            onClick={about.open}
            style={{ display: "flex", alignItems: "center", gap: 4 }}
          >
            <IconInfoCircle size={13} /> About
          </Anchor>
          <SidebarFooter version={ver.data?.version} />
        </Stack>
      </AppShell.Navbar>

      <AppShell.Main>
        <Outlet />
      </AppShell.Main>

      <AboutModal
        opened={aboutOpen}
        onClose={about.close}
        version={ver.data?.version}
      />
    </AppShell>
  );
}
