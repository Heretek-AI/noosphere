import React from "react";

import Button from "components/buttons/Button";
import Modal from "components/Modal";

const baseClass = "add-software-modal";

interface IAllTeamsMessageProps {
  onExit: () => void;
}

const AllTeamsMessage = ({ onExit }: IAllTeamsMessageProps) => {
  return (
    <>
      <p>
        Please select a fleet first. Software can&apos;t be added when{" "}
        <b>All fleets</b> is selected.
      </p>
      <div className="modal-cta-wrap">
        <Button onClick={onExit}>Close</Button>
      </div>
    </>
  );
};

interface IAddSoftwareModalProps {
  onExit: () => void;
}

const AddSoftwareModal = ({ onExit }: IAddSoftwareModalProps) => {
  return (
    <Modal title="Add software" onExit={onExit} className={baseClass}>
      <AllTeamsMessage onExit={onExit} />
    </Modal>
  );
};

export default AddSoftwareModal;
