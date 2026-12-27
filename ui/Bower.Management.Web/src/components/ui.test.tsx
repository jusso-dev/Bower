import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Collector } from "../types";
import { CollectorTable, CopyButton, CoverageRow, Metric, ResourceState } from "./ui";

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

  it("resets CopyButton status when text changes and clamps CoverageRow percentages", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true
    });

    const { rerender } = render(<CopyButton text="token-one" label="Copy token" />);
    fireEvent.click(screen.getByRole("button", { name: "Copy token" }));
    await waitFor(() => expect(screen.getByRole("status").textContent).toBe("Copied."));
    expect(writeText).toHaveBeenCalledWith("token-one");

    rerender(<CopyButton text="token-two" label="Copy token" />);
    expect(screen.getByRole("status").textContent).toBe("");

    rerender(<CoverageRow label="Healthy collectors" value={15} total={10} />);
    const progress = screen.getByRole("progressbar", { name: "Healthy collectors: 100%" });
    expect(progress.getAttribute("value")).toBe("100");
  });

  it("guards CoverageRow and Metric against NaN and non-finite numbers", () => {
    const { rerender } = render(<CoverageRow label="Reporting" value={Number.NaN} total={10} />);
    let progress = screen.getByRole("progressbar", { name: "Reporting: 0%" });
    expect(progress.getAttribute("value")).toBe("0");
    expect(screen.getByText("0")).toBeTruthy();

    rerender(<CoverageRow label="Reporting" value={Number.POSITIVE_INFINITY} total={Number.POSITIVE_INFINITY} />);
    progress = screen.getByRole("progressbar", { name: "Reporting: 0%" });
    expect(progress.getAttribute("value")).toBe("0");

    rerender(<CoverageRow label="Reporting" value={5} total={Number.NaN} />);
    progress = screen.getByRole("progressbar", { name: "Reporting: 0%" });
    expect(progress.getAttribute("value")).toBe("0");

    rerender(<Metric label="Queued" value={Number.NaN} />);
    expect(screen.getByText("0")).toBeTruthy();
  });
});
