import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AuthenticationProvider } from "../auth";
import { AccessProvider } from "../hooks/useAccess";
import type { Access } from "../types";
import { AccessPage } from "./AccessPage";

function renderAccess(props: { data: Access | null; loading?: boolean; error?: string | null; reload?: () => void }) {
  return render(
    <AuthenticationProvider>
      <MemoryRouter>
        <AccessProvider
          data={props.data}
          loading={props.loading ?? false}
          error={props.error ?? null}
          reload={props.reload ?? (() => {})}
        >
          <AccessPage />
        </AccessProvider>
      </MemoryRouter>
    </AuthenticationProvider>
  );
}

afterEach(() => {
  cleanup();
});

describe("AccessPage", () => {
  it("displays the current Entra session, assigned roles, and role specification", () => {
    const reload = vi.fn();
    renderAccess({
      data: {
        objectId: "oid-1234",
        displayName: "Alex Operator",
        roles: ["Bower.Operator", "Bower.Viewer"],
        developmentAuthentication: false
      },
      reload
    });

    expect(screen.getByText("Alex Operator")).toBeTruthy();
    expect(screen.getByText("oid-1234")).toBeTruthy();
    expect(screen.getByText("Entra ID")).toBeTruthy();
    expect(screen.getAllByText("Bower.Operator").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("Bower.Collector")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it("guides users without assigned Bower roles and supports retry on access error", () => {
    renderAccess({
      data: {
        objectId: "oid-empty",
        displayName: "New User",
        roles: [],
        developmentAuthentication: true
      }
    });
    expect(screen.getByText(/No Bower roles were returned/i)).toBeTruthy();
    expect(screen.getByText("Development")).toBeTruthy();

    cleanup();
    const reload = vi.fn();
    renderAccess({
      data: null,
      error: "Could not check your permissions.",
      reload
    });
    expect(screen.getByRole("alert").textContent).toMatch(/Could not check your permissions/i);
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(reload).toHaveBeenCalledTimes(1);
  });
});
