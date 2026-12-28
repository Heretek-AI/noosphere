import { screen } from "@testing-library/react";
import React from "react";

import { createMockConfig } from "__mocks__/configMock";
import { createCustomRenderer } from "test/test-utils";

import IdentityProviders from "./IdentityProviders";

const renderWith = () =>
  createCustomRenderer({
    withBackendMock: true,
    context: { app: { config: createMockConfig() } },
  });

describe("IdentityProviders", () => {
  it("renders the identity provider sections without license gating", async () => {
    const render = renderWith();
    render(<IdentityProviders appConfig={createMockConfig()} />);

    expect(
      screen.queryByText("This feature is included in Fleet Premium.")
    ).not.toBeInTheDocument();
    expect(await screen.findByText("Google Workspace")).toBeInTheDocument();
  });
});
