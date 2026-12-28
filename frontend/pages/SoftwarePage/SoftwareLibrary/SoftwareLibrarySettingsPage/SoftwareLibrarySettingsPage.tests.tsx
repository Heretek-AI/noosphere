import { screen, waitFor, within } from "@testing-library/react";
import React from "react";

import { createMockTeamSummary } from "__mocks__/teamMock";
import createMockUser from "__mocks__/userMock";
import { emptySelfServiceCategoriesHandler } from "test/handlers/self-service-categories-handlers";
import mockServer from "test/mock-server";
import { createCustomRenderer, createMockRouter } from "test/test-utils";

import SoftwareLibrarySettingsPage from "./SoftwareLibrarySettingsPage";

const mockTeam = createMockTeamSummary({ id: 1, name: "Workstations" });

const adminContext = {
  app: {
    isGlobalAdmin: true,
    currentUser: createMockUser({ global_role: "admin" }),
    availableTeams: [mockTeam],
    setCurrentTeam: jest.fn(),
  },
};

interface ILocationOpts {
  section?: string;
  extraQuery?: string;
}

const buildLocation = ({ section, extraQuery = "" }: ILocationOpts = {}) => {
  const basePath = section
    ? `/software/library/settings/${section}`
    : "/software/library/settings";
  const search = `?fleet_id=1${extraQuery ? `&${extraQuery}` : ""}`;
  return {
    pathname: basePath,
    search,
    query: { fleet_id: "1" },
    hash: "",
  };
};

describe("SoftwareLibrarySettingsPage", () => {
  beforeEach(() => jest.clearAllMocks());

  it("renders the library settings without a license gate", async () => {
    mockServer.use(emptySelfServiceCategoriesHandler);
    const render = createCustomRenderer({
      withBackendMock: true,
      context: {
        app: {
          isGlobalAdmin: true,
          currentUser: createMockUser({ global_role: "admin" }),
          availableTeams: [mockTeam],
          setCurrentTeam: jest.fn(),
        },
      },
    });

    render(
      <SoftwareLibrarySettingsPage
        router={createMockRouter()}
        location={buildLocation({ section: "categories" })}
        params={{ section: "categories" }}
      />
    );

    expect(
      screen.queryByText("This feature is included in Fleet Premium.")
    ).not.toBeInTheDocument();
    expect(screen.getByRole("button", { expanded: false })).toBeInTheDocument();
    expect(
      await screen.findByRole("heading", {
        level: 2,
        name: "Self-service categories",
      })
    ).toBeInTheDocument();
  });

  it("redirects to the categories section when no :section is in the URL", async () => {
    mockServer.use(emptySelfServiceCategoriesHandler);
    const router = createMockRouter();
    const render = createCustomRenderer({
      withBackendMock: true,
      context: adminContext,
    });

    render(
      <SoftwareLibrarySettingsPage
        router={router}
        location={buildLocation()}
        params={{}}
      />
    );

    await waitFor(() => {
      expect(router.replace).toHaveBeenCalledWith({
        pathname: "/software/library/settings/categories",
        search: "?fleet_id=1",
      });
    });
  });

  it("redirects an unknown :section back to categories, preserving query", async () => {
    mockServer.use(emptySelfServiceCategoriesHandler);
    const router = createMockRouter();
    const render = createCustomRenderer({
      withBackendMock: true,
      context: adminContext,
    });

    render(
      <SoftwareLibrarySettingsPage
        router={router}
        location={buildLocation({
          section: "nope",
          extraQuery: "add_category=1",
        })}
        params={{ section: "nope" }}
      />
    );

    await waitFor(() => {
      expect(router.replace).toHaveBeenCalledWith({
        pathname: "/software/library/settings/categories",
        search: "?fleet_id=1&add_category=1",
      });
    });
  });

  it("renders the categories section when :section=categories", async () => {
    mockServer.use(emptySelfServiceCategoriesHandler);
    const render = createCustomRenderer({
      withBackendMock: true,
      context: adminContext,
    });

    render(
      <SoftwareLibrarySettingsPage
        router={createMockRouter()}
        location={buildLocation({ section: "categories" })}
        params={{ section: "categories" }}
      />
    );

    expect(
      await screen.findByText("No self-service categories")
    ).toBeInTheDocument();
  });

  it("renders both side-nav items with the current section marked active", async () => {
    mockServer.use(emptySelfServiceCategoriesHandler);
    const render = createCustomRenderer({
      withBackendMock: true,
      context: adminContext,
    });

    render(
      <SoftwareLibrarySettingsPage
        router={createMockRouter()}
        location={buildLocation({ section: "categories" })}
        params={{ section: "categories" }}
      />
    );

    // The fleet dropdown renders for the selected fleet.
    expect(screen.getByRole("button", { expanded: false })).toBeInTheDocument();

    // The nav item and the section header both read "Self-service categories",
    // so match the h2 specifically to confirm the section rendered.
    expect(
      await screen.findByRole("heading", {
        level: 2,
        name: "Self-service categories",
      })
    ).toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "settings" });
    expect(within(nav).getByText("Patch deadline")).toBeInTheDocument();

    // react-router <Link> renders no href without a Router in Jest, so the
    // anchor has no link role. aria-current marks the current section.
    const currentItems = within(nav)
      .getAllByRole("listitem")
      .filter((li) => li.querySelector("[aria-current='page']"));
    expect(currentItems).toHaveLength(1);
    expect(currentItems[0]).toHaveTextContent("Self-service categories");
  });
});
