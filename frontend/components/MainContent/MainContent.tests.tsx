import { screen } from "@testing-library/react";
import React from "react";

import {
  createMockConfig,
  createMockMdmConfig,
  DEFAULT_LICENSE_MOCK,
} from "__mocks__/configMock";
import { createCustomRenderer } from "test/test-utils";

import MainContent from "./MainContent";

const GRAPH_BANNER_TEXT =
  "Your Microsoft Graph client secret is expired, deleted, or has missing " +
  "permissions. Windows Autopilot devices won't sync to Fleet as pending " +
  "hosts. Users with the admin role in Fleet can update the credential.";

const EJBCA_EXPIRED_TEXT = /client certificate of an EJBCA certificate authority \(CA\) has expired/i;
const EJBCA_EXPIRING_TEXT = /client certificate of an EJBCA certificate authority \(CA\) is less than 30 days from expiration/i;

const renderMainContent = ({
  credentialInvalid = false,
  isVppExpired = false,
  isEJBCACertExpired = false,
  willEJBCACertExpire = false,
} = {}) => {
  const render = createCustomRenderer({
    withBackendMock: true,
    context: {
      app: {
        isVppExpired,
        isEJBCACertExpired,
        willEJBCACertExpire,
        config: createMockConfig({
          mdm: createMockMdmConfig({
            microsoft_graph_credential_invalid: credentialInvalid,
          }),
        }),
      },
    },
  });

  return render(
    <MainContent>
      <div>content</div>
    </MainContent>
  );
};

describe("MainContent app-wide banners", () => {
  it("shows the Microsoft Graph banner when the credential is invalid", () => {
    renderMainContent({ credentialInvalid: true });
    expect(screen.getByText(GRAPH_BANNER_TEXT)).toBeInTheDocument();
  });

  it("does not show the banner when the credential is healthy", () => {
    renderMainContent({ credentialInvalid: false });
    expect(screen.queryByText(GRAPH_BANNER_TEXT)).not.toBeInTheDocument();
  });

  it("yields to the VPP banner, which sits above it in the priority order", () => {
    // Only one banner renders at a time.
    renderMainContent({ credentialInvalid: true, isVppExpired: true });
    expect(screen.queryByText(GRAPH_BANNER_TEXT)).not.toBeInTheDocument();
    expect(
      screen.getByText(/Volume Purchasing Program \(VPP\) content token/i)
    ).toBeInTheDocument();
  });

  it("shows the EJBCA banner when a client certificate has expired, or is about to", () => {
    const { unmount } = renderMainContent({ isEJBCACertExpired: true });
    expect(screen.getByText(EJBCA_EXPIRED_TEXT)).toBeInTheDocument();
    unmount();

    renderMainContent({ willEJBCACertExpire: true });
    expect(screen.getByText(EJBCA_EXPIRING_TEXT)).toBeInTheDocument();
  });

  it("shows the EJBCA banner below the VPP banner and above the Microsoft Graph one", () => {
    const { unmount } = renderMainContent({
      isEJBCACertExpired: true,
      isVppExpired: true,
    });
    expect(screen.queryByText(EJBCA_EXPIRED_TEXT)).not.toBeInTheDocument();
    unmount();

    renderMainContent({ isEJBCACertExpired: true, credentialInvalid: true });
    expect(screen.getByText(EJBCA_EXPIRED_TEXT)).toBeInTheDocument();
    expect(screen.queryByText(GRAPH_BANNER_TEXT)).not.toBeInTheDocument();
  });

  it("shows the EJBCA banner on a free-tier config", () => {
    renderMainContent({ isEJBCACertExpired: true });
    expect(screen.getByText(EJBCA_EXPIRED_TEXT)).toBeInTheDocument();
  });
});

describe("MainContent license banners", () => {
  const renderWithLicense = ({
    hostCount,
    deviceCount = 50,
    expiration = "2099-01-01T00:00:00Z",
  }: {
    hostCount?: number;
    deviceCount?: number;
    expiration?: string;
  }) => {
    const render = createCustomRenderer({
      withBackendMock: true,
      context: {
        app: {
          hostCount,
          config: createMockConfig({
            license: {
              ...DEFAULT_LICENSE_MOCK,
              expiration,
              device_count: deviceCount,
            },
          }),
        },
      },
    });
    return render(
      <MainContent>
        <div>content</div>
      </MainContent>
    );
  };

  it("does not show a license host limit banner when hosts exceed the licensed count", () => {
    renderWithLicense({ hostCount: 61 });
    expect(screen.queryByText(/Your license covers/)).not.toBeInTheDocument();
  });

  it("does not show a license host limit banner until hosts are more than 20% over the licensed count", () => {
    renderWithLicense({ hostCount: 60 });
    expect(screen.queryByText(/Your license covers/)).not.toBeInTheDocument();
  });

  it("does not show a license host limit banner when the host count isn't loaded", () => {
    renderWithLicense({ hostCount: undefined });
    expect(screen.queryByText(/Your license covers/)).not.toBeInTheDocument();
  });

  it("does not show a license host limit banner when the license has no host limit", () => {
    renderWithLicense({ hostCount: 61, deviceCount: 0 });
    expect(screen.queryByText(/Your license covers/)).not.toBeInTheDocument();
  });

  it("does not show license banners for any license tier", () => {
    renderWithLicense({
      hostCount: 61,
      expiration: "2020-01-01T00:00:00Z",
    });
    expect(screen.queryByText(/Your license covers/)).not.toBeInTheDocument();
    expect(
      screen.queryByText(/license is about to expire/i)
    ).not.toBeInTheDocument();
  });

  it("does not show a license expiration banner when the license is expired", () => {
    renderWithLicense({ expiration: "2020-01-01T00:00:00Z" });
    expect(
      screen.queryByText(/license is about to expire/i)
    ).not.toBeInTheDocument();
  });
});
