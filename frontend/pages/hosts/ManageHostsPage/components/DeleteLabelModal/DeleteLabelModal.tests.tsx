import { screen } from "@testing-library/react";
import React from "react";

import { createCustomRenderer } from "test/test-utils";

import DeleteLabelModal from "./DeleteLabelModal";

const baseProps = {
  onSubmit: jest.fn(),
  onCancel: jest.fn(),
  isUpdatingLabel: false,
};

describe("DeleteLabelModal", () => {
  it("warns about configuration profiles, software targets, and reports/policies", () => {
    const render = createCustomRenderer({
      context: { app: {} },
    });

    render(<DeleteLabelModal {...baseProps} />);

    expect(
      screen.getByText(/targeted in a configuration profile/i)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/used in custom software targets/i)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/reports and policies that target this label/i)
    ).toBeInTheDocument();
  });

  it("shows the label warnings without a license tier", () => {
    const render = createCustomRenderer({
      context: { app: {} },
    });

    render(<DeleteLabelModal {...baseProps} />);

    expect(
      screen.getByText(/used in custom software targets/i)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/targeted in a configuration profile/i)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/reports and policies that target this label/i)
    ).toBeInTheDocument();
  });
});
