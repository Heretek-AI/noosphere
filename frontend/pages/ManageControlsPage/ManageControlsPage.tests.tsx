import { screen } from "@testing-library/react";
import React from "react";

import PATHS from "router/paths";
import { createCustomRenderer, createMockRouter } from "test/test-utils";

import ManageControlsPage from "./ManageControlsPage";

// Drive teamIdForApi directly so we can assert how ManageControlsPage forwards
// it to its sub-pages.
const mockUseTeamIdParam = jest.fn();
jest.mock("hooks/useTeamIdParam", () => ({
  __esModule: true,
  default: () => mockUseTeamIdParam(),
}));

// A stand-in Controls sub-page that surfaces the teamIdForApi it's handed.
const TestSubPage = ({ teamIdForApi }: { teamIdForApi?: number }) => (
  <div data-testid="sub-page">teamIdForApi={String(teamIdForApi)}</div>
);

const renderPage = (teamIdForApi: number | undefined) => {
  mockUseTeamIdParam.mockReturnValue({
    currentTeamId: teamIdForApi,
    userTeams: [],
    teamIdForApi,
    handleTeamChange: jest.fn(),
  });

  const render = createCustomRenderer({
    withBackendMock: true,
    context: { app: { isGlobalAdmin: true } },
  });

  return render(
    <ManageControlsPage
      location={{
        pathname: PATHS.CONTROLS_OS_SETTINGS,
        search: "",
        query: {},
      }}
      router={createMockRouter()}
    >
      <TestSubPage />
    </ManageControlsPage>
  );
};

describe("ManageControlsPage - teamIdForApi forwarded to sub-pages", () => {
  afterEach(() => jest.clearAllMocks());

  it("does not coerce undefined teamIdForApi to 'No team' while the selected fleet resolves", () => {
    renderPage(undefined);
    expect(screen.getByTestId("sub-page")).toHaveTextContent(
      "teamIdForApi=undefined"
    );
  });

  it("forwards the resolved teamIdForApi", () => {
    renderPage(5);
    expect(screen.getByTestId("sub-page")).toHaveTextContent("teamIdForApi=5");
  });
});
