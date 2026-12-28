import React from "react";

import Button from "components/buttons/Button";
import CustomLink from "components/CustomLink";
import Modal from "components/Modal";
import { IIntegrationType } from "interfaces/integration";

import JiraPreviewPremium from "../../../../../assets/images/jira-vuln-software-preview-premium-400x517@2x.png";
import ZendeskPreviewPremium from "../../../../../assets/images/zendesk-vuln-software-preview-premium-400x455@2x.png";

const baseClass = "preview-ticket-modal";

interface IPreviewTicketModalProps {
  onCancel: () => void;
  integrationType: IIntegrationType;
}

const PreviewTicketModal = ({
  onCancel,
  integrationType,
}: IPreviewTicketModalProps): JSX.Element => {
  const screenshot =
    integrationType === "jira" ? (
      <img
        src={JiraPreviewPremium}
        alt="Jira ticket"
        className={`${baseClass}__jira-screenshot`}
      />
    ) : (
      <img
        src={ZendeskPreviewPremium}
        alt="Zendesk ticket"
        className={`${baseClass}__zendesk-screenshot`}
      />
    );

  return (
    <Modal
      title="Example ticket"
      onExit={onCancel}
      onEnter={onCancel}
      className={baseClass}
      width="large"
    >
      <p className="automations-learn-more">
        Want to learn more about how automations in Fleet work?{" "}
        <CustomLink
          url="https://heretek-ai.github.io/noosphere-site/docs/using-fleet/automations"
          text="Check out the Fleet documentation"
          newTab
        />
      </p>
      <div className={`${baseClass}__example`}>{screenshot}</div>
      <div className="modal-cta-wrap">
        <Button onClick={onCancel}>Close</Button>
      </div>
    </Modal>
  );
};

export default PreviewTicketModal;
