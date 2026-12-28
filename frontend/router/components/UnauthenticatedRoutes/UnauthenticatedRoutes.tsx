import React from "react";

interface IAppProps {
  children: JSX.Element;
}

export const UnauthenticatedRoutes = ({ children }: IAppProps): JSX.Element => {
  if (window.location.hostname.includes(".sandbox.heretek-ai.github.io/noosphere-site")) {
    window.location.href = "https://heretek-ai.github.io/noosphere-site/try-fleet/login";
  }
  return <div>{children}</div>;
};

export default UnauthenticatedRoutes;
