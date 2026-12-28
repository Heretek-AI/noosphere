import React from "react";

import { IConfig } from "interfaces/config";

import GoogleWorkspaceSection from "./components/GoogleWorkspaceSection";
import IdentityProviderSection from "./components/IdentityProviderSection";

const baseClass = "identity-providers";

interface IIdentityProvidersProps {
  appConfig: IConfig;
}

const IdentityProviders = ({ appConfig }: IIdentityProvidersProps) => {
  return (
    <div className={baseClass}>
      <IdentityProviderSection />
      <GoogleWorkspaceSection appConfig={appConfig} />
    </div>
  );
};

export default IdentityProviders;
