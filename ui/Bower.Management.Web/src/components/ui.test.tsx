import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Collector } from "../types";
import { CollectorTable, ResourceState } from "./ui";

const base: Collector = {
  id: "c1",
  machineName: "app-01",
  environment: "production",
  version: "0.1.0",
  status: "Active",
  principalObjectId: "p",
  firstSeenAt: "2026-10-08T00:00:00Z",
  lastSeenAt: "2026-10-08T00:00:00Z",
  configurationHash: "sha256:c",
  policyHash: "sha256:abcdef0123456789",
  queueDepth: 0,
  deliveryStatus: "healthy",
  sources: [],
  outputs: []
};

describe("Collector table policy and dead-letter state", () => {
  afterEach(() => cleanup());

  it("shows in-sync, drifted and unassigned policy states", () => {
    render(
      <CollectorTable
        collectors={[
          { ...base, id: "sync", desiredPolicyHash: base.policyHash, policyInSync: true },
          { ...base, id: "drift", desiredPolicyHash: "sha256:other", policyInSync: false, deadLettered: 3 },
          { ...base, id: "unset", policyInSync: null }
        ]}
      />
    );

    expect(screen.getByText("In sync · abcdef01")).toBeTruthy();
    expect(screen.getByText("Drift · abcdef01")).toBeTruthy();
    expect(screen.getByText("Unassigned · abcdef01")).toBeTruthy();
    expect(screen.getByText("3 dead-lettered")).toBeTruthy();
    // No privacy profile version assigned to any of them.
    expect(screen.getAllByText("Unassigned")).toHaveLength(3);
  });

  it("announces loading state and offers retry button on ResourceState errors", () => {
    const { rerender } = render(
      <ResourceState loading={true} error={null} data={null}>
        {() => <div>loaded</div>}
      </ResourceState>
    );
    const loading = screen.getByRole("status", { name: "Loading" });
    expect(loading.getAttribute("aria-busy")).toBe("true");

    const retry = vi.fn();
    rerender(
      <ResourceState loading={false} error="Management API unavailable." data={null} onRetry={retry}>
        {() => <div>loaded</div>}
      </ResourceState>
    );
    expect(screen.getByRole("alert").textContent).toContain("Management API unavailable.");
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(retry).toHaveBeenCalledTimes(1);
  });
});
