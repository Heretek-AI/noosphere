import React from "react";

import CustomLink from "components/CustomLink";
import InfoBanner from "components/InfoBanner";

const baseClass = "license-expiry-banner";

const LicenseExpirationBanner = (): JSX.Element => {
  return (
    <InfoBanner
      className={baseClass}
      color="yellow"
      cta={
        <CustomLink
          url="https://heretek-ai.github.io/noosphere-site/learn-more-about/downgrading"
          text="Downgrade or renew"
          newTab
          variant="banner-link"
        />
      }
    >
      Your Fleet Premium license is about to expire.
    </InfoBanner>
  );
};

export default LicenseExpirationBanner;
