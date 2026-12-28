import React from "react";

import Card from "components/Card";
import { IIntegrationType } from "interfaces/integration";

import JiraPreviewPremium from "../../../../../../../../assets/images/jira-policy-automation-preview-premium-400x316@2x.png";
import ZendeskPreviewPremium from "../../../../../../../../assets/images/zendesk-policy-automation-preview-premium-400x483@2x.png";

const baseClass = "example-ticket";

interface IExampleTicketProps {
  integrationType?: IIntegrationType;
}

const ExampleTicket = ({
  integrationType,
}: IExampleTicketProps): JSX.Element => {
  const screenshot =
    integrationType === "jira" ? (
      <img
        src={JiraPreviewPremium}
        alt="Jira example policy automation ticket"
        className={`${baseClass}__screenshot`}
      />
    ) : (
      <img
        src={ZendeskPreviewPremium}
        alt="Zendesk example policy automation ticket"
        className={`${baseClass}__screenshot`}
      />
    );

  return (
    <Card className={baseClass} color="grey">
      {screenshot}
    </Card>
  );
};

export default ExampleTicket;
