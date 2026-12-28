import React, { useContext } from "react";

import Button from "components/buttons/Button";
import Modal from "components/Modal";
import { AppContext } from "context/app";

const baseClass = "rerun-script-modal";

interface IRerunScriptModalProps {
  scriptName: string;
  scriptId: number;
  onCancel: () => void;
  onRerun: (scriptId: number) => void;
}

const RerunScriptModal = ({
  scriptName,
  scriptId,
  onCancel,
  onRerun,
}: IRerunScriptModalProps) => {
  const { currentTeam } = useContext(AppContext);

  const messageSuffix = currentTeam?.id
    ? " assigned to this fleet"
    : " that are unassigned";

  return (
    <Modal
      className={baseClass}
      title="Rerun Script"
      onExit={onCancel}
      onEnter={() => onRerun(scriptId)}
    >
      <>
        <p>
          This action will rerun script{" "}
          <span className={`${baseClass}__script-name`}>{scriptName}</span> on
          all macOS hosts {messageSuffix}.
        </p>
        <p>This may cause the script to run more than once on some hosts.</p>
        <div className="modal-cta-wrap">
          <Button type="button" onClick={() => onRerun(scriptId)}>
            Rerun
          </Button>
          <Button onClick={onCancel} variant="secondary">
            Cancel
          </Button>
        </div>
      </>
    </Modal>
  );
};

export default RerunScriptModal;
